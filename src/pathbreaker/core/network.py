"""Internet reachability of EC2 instances.

An instance is reachable from the internet on a port only if **all** of these hold:

1. it has a public IPv4 address (``public_ip``; unknown → MAYBE);
2. its subnet's route table (explicit association, else the VPC's main table) has a route for
   ``0.0.0.0/0`` to an internet gateway;
3. one of its security groups allows inbound traffic from a public CIDR on that port
   (``0.0.0.0/0`` → YES; a narrower public range → MAYBE, the attacker may or may not be inside it);
4. the subnet's network ACL allows that inbound traffic (rules evaluated in order, first match
   wins) **and**, because NACLs are stateless, allows the return traffic on ephemeral ports.

The analysis is per port segment: port ranges are split at every rule boundary so the result is
exact for every port, not just for sample ports.

IPv6 is handled conservatively: a ``::/0`` security-group rule is reported as a finding, but the
instance's IPv6 address and ``::/0`` routes are not modelled, so it only yields a MAYBE.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from pathbreaker.core.model import (
    Instance,
    Inventory,
    NaclEntry,
    NetworkAcl,
    RouteTable,
    SgRule,
    Tri,
)

INTERNET_V4 = ipaddress.ip_network("0.0.0.0/0")
EPHEMERAL = (1024, 65535)
COMMON_EPHEMERAL = (32768, 65535)

_PROTO_NUM = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "-1": "-1", "all": "-1"}


def norm_proto(p: str | int | None) -> str:
    s = str(p).lower() if p is not None else "-1"
    return _PROTO_NUM.get(s, s)


def is_public_cidr(cidr: str) -> bool:
    """True if any address in the CIDR is globally routable (not RFC1918, loopback, etc.)."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen == 0:
        return True
    if net.version == 4:
        private = [
            ipaddress.ip_network(c)
            for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")
        ]
        return not any(net.subnet_of(p) for p in private)  # type: ignore[arg-type]
    return not (net.is_private or net.is_link_local or net.is_loopback)


def cidr_relation(attacker: str, rule_cidr: str) -> Tri:
    """YES if every attacker address is inside ``rule_cidr``, NO if none is, MAYBE otherwise."""
    a = ipaddress.ip_network(attacker, strict=False)
    r = ipaddress.ip_network(rule_cidr, strict=False)
    if a.version != r.version:
        return Tri.NO
    if not is_public_cidr(rule_cidr):
        return Tri.NO  # an internet attacker never has a private source address
    if a.subnet_of(r):  # type: ignore[arg-type]
        return Tri.YES
    if a.overlaps(r):
        return Tri.MAYBE
    return Tri.NO


def _ports(proto: str, from_port: int | None, to_port: int | None) -> tuple[int, int]:
    if proto == "-1" or from_port is None or to_port is None:
        return (0, 65535)
    if from_port == -1:  # icmp "all types"
        return (0, 65535)
    return (from_port, to_port)


@dataclass
class Exposure:
    result: Tri
    ports: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    via_nodes: list[str] = field(default_factory=list)
    fix_keys: list[str] = field(default_factory=list)
    open_rules: list[tuple[str, SgRule]] = field(default_factory=list)  # (sg id, rule)
    route_table_id: str | None = None


def _route_table_for(inv: Inventory, subnet_id: str, vpc_id: str | None) -> RouteTable | None:
    for rt in inv.route_tables:
        if subnet_id in rt.subnet_ids:
            return rt
    for rt in inv.route_tables:
        if rt.is_main and rt.vpc_id == vpc_id:
            return rt
    return None


def _nacl_for(inv: Inventory, subnet_id: str, vpc_id: str | None) -> NetworkAcl | None:
    for n in inv.network_acls:
        if subnet_id in n.subnet_ids:
            return n
    for n in inv.network_acls:
        if n.is_default and n.vpc_id == vpc_id:
            return n
    return None


def _nacl_decision(entries: list[NaclEntry], egress: bool, attacker: str, proto: str, lo: int, hi: int) -> Tri:
    """First-match evaluation for one port segment [lo, hi] of one protocol.

    A rule whose CIDR only partly overlaps the attacker's range may or may not apply, so its
    decision is kept as a possibility and evaluation continues with the next rule.
    """
    partial: set[Tri] = set()
    for e in sorted((x for x in entries if x.egress == egress), key=lambda x: x.rule_no):
        if e.rule_no == 32767:
            continue  # the implicit "*" deny is handled at the end
        ep = norm_proto(e.protocol)
        if ep not in ("-1", proto):
            continue
        plo, phi = _ports(ep, e.from_port, e.to_port)
        if phi < lo or plo > hi:
            continue
        rel = cidr_relation(attacker, e.cidr)
        if rel is Tri.NO:
            continue
        decision = Tri.YES if e.action == "allow" else Tri.NO
        if rel is Tri.MAYBE:
            partial.add(decision)
            continue
        return decision if partial <= {decision} else Tri.MAYBE
    return Tri.NO if partial <= {Tri.NO} else Tri.MAYBE  # implicit deny


def _segments(entries: list[NaclEntry], egress: bool, lo: int, hi: int) -> list[tuple[int, int]]:
    cuts = {lo, hi + 1}
    for e in entries:
        if e.egress != egress:
            continue
        plo, phi = _ports(norm_proto(e.protocol), e.from_port, e.to_port)
        for c in (plo, phi + 1):
            if lo < c <= hi:
                cuts.add(c)
    pts = sorted(cuts)
    return [(pts[i], pts[i + 1] - 1) for i in range(len(pts) - 1)]


def _fmt(proto: str, lo: int, hi: int) -> str:
    p = "all" if proto == "-1" else proto
    return f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}"


def instance_exposure(inv: Inventory, inst: Instance) -> Exposure:
    ev: list[str] = []
    via: list[str] = []
    fixes: list[str] = []

    # 1. public IP
    ip = Tri.of(inst.public_ip)
    if ip is Tri.NO:
        return Exposure(Tri.NO, evidence=[f"instance {inst.name} has no public IP address"])
    ev.append(f"instance {inst.name} {'has' if ip is Tri.YES else 'may get'} a public IPv4 address")
    fixes.append(f"ec2-public-ip|ec2:{inst.name}")

    # 2. route
    subnet = inv.subnet(inst.subnet_id)
    if inst.subnet_id is None or subnet is None:
        route = Tri.MAYBE
        rt = None
        ev.append("subnet unknown, so the route to the internet gateway cannot be checked")
    else:
        via.append(f"subnet:{subnet.name or subnet.id}")
        rt = _route_table_for(inv, subnet.id, subnet.vpc_id or inst.vpc_id)
        if rt is None:
            if inv.implicit_vpc_defaults:
                route = Tri.NO
                ev.append(
                    f"subnet {subnet.name or subnet.id} uses the VPC main route table, which only has the local route"
                )
            else:
                route = Tri.MAYBE
                ev.append(f"route table of subnet {subnet.name or subnet.id} not assessed")
        else:
            route = Tri.NO
            for r in rt.routes:
                if r.destination in ("0.0.0.0/0",) and r.target_kind in ("igw", "unknown"):
                    route = Tri.YES if r.target_kind == "igw" else Tri.MAYBE
                    ev.append(f"route table {rt.name or rt.id} sends 0.0.0.0/0 to {r.target}")
                    fixes.append(f"route-igw|{rt.name or rt.id}")
                    break
            if route is Tri.NO:
                ev.append(f"route table {rt.name or rt.id} has no default route to an internet gateway")
    if route is Tri.NO:
        return Exposure(Tri.NO, evidence=ev)

    # 3. security groups: collect (attacker cidr, proto, lo, hi, base tri)
    candidates: list[tuple[str, str, int, int, Tri, str, SgRule | None]] = []
    sg_result = Tri.NO
    if inst.security_groups_unknown:
        sg_result = Tri.MAYBE
        ev.append("security groups unknown before apply")
    for gid in inst.security_group_ids:
        sg = inv.security_group(gid)
        if sg is None:
            sg_result = sg_result | Tri.MAYBE
            ev.append(f"security group {gid} not assessed")
            continue
        via.append(f"sg:{sg.name}")
        if sg.ingress_unknown:
            sg_result = sg_result | Tri.MAYBE
            ev.append(f"ingress rules of {sg.name} unknown")
        for rule in sg.ingress:
            if rule.cidr is None or not is_public_cidr(rule.cidr):
                continue
            proto = norm_proto(rule.protocol)
            if proto not in ("-1", "tcp", "udp"):
                continue
            lo, hi = _ports(proto, rule.from_port, rule.to_port)
            if ipaddress.ip_network(rule.cidr, strict=False).version == 6:
                base = Tri.MAYBE  # IPv6 addressing of the instance is not modelled
            else:
                base = Tri.YES if ipaddress.ip_network(rule.cidr, strict=False).prefixlen == 0 else Tri.MAYBE
            candidates.append((rule.cidr, proto, lo, hi, base, sg.name, rule))
    if not candidates and sg_result is Tri.NO:
        ev.append("no security group allows inbound traffic from a public address range")
        return Exposure(Tri.NO, evidence=ev)
    if sg_result is Tri.MAYBE:
        # Unknown security group rules might admit anything from anywhere. Still run that through
        # the network ACL: an ACL that blocks the internet blocks it whatever the SG says.
        candidates.append(("0.0.0.0/0", "-1", 0, 65535, Tri.MAYBE, "(unknown rules)", None))

    # 4. NACL
    nacl = _nacl_for(inv, subnet.id, subnet.vpc_id) if subnet else None
    if nacl is None and inv.implicit_vpc_defaults:
        nacl_entries: list[NaclEntry] | None = [
            NaclEntry(rule_no=100, egress=False, protocol="-1", cidr="0.0.0.0/0", action="allow"),
            NaclEntry(rule_no=100, egress=True, protocol="-1", cidr="0.0.0.0/0", action="allow"),
            NaclEntry(rule_no=101, egress=False, protocol="-1", cidr="::/0", action="allow"),
            NaclEntry(rule_no=101, egress=True, protocol="-1", cidr="::/0", action="allow"),
        ]
        nacl_label = "default network ACL (allows all)"
    elif nacl is None:
        nacl_entries = None
        nacl_label = "network ACL not assessed"
    else:
        nacl_entries = nacl.entries
        nacl_label = f"network ACL {nacl.id}"

    best = Tri.NO
    open_ports: list[str] = []
    open_rules: list[tuple[str, SgRule]] = []
    for cidr, proto, lo, hi, base, sg_name, cand_rule in candidates:
        attacker = cidr  # the attacker is somewhere inside the range the SG admits
        rule_best = Tri.NO
        if nacl_entries is None:
            rule_best = Tri.MAYBE
            seg_ports = [_fmt(proto, lo, hi)]
        else:
            protos = ["tcp", "udp"] if proto == "-1" else [proto]
            seg_ports = []
            for pr in protos:
                for slo, shi in _segments(nacl_entries, False, lo, hi):
                    inbound = _nacl_decision(nacl_entries, False, attacker, pr, slo, shi)
                    if inbound is Tri.NO:
                        continue
                    if pr == "tcp":
                        full = all(
                            _nacl_decision(nacl_entries, True, attacker, pr, a, b) is Tri.YES
                            for a, b in _segments(nacl_entries, True, *COMMON_EPHEMERAL)
                        )
                        none = all(
                            _nacl_decision(nacl_entries, True, attacker, pr, a, b) is Tri.NO
                            for a, b in _segments(nacl_entries, True, *EPHEMERAL)
                        )
                        outbound = Tri.YES if full else (Tri.NO if none else Tri.MAYBE)
                    else:
                        outbound = Tri.YES  # no reply needed for the request to arrive
                    seg = inbound & outbound
                    if seg is not Tri.NO:
                        rule_best = rule_best | seg
                        seg_ports.append(_fmt(pr, slo, shi))
        verdict = base & rule_best
        if verdict is Tri.NO:
            continue
        best = best | verdict
        open_ports += seg_ports
        if cand_rule is None:
            ev.append(f"{nacl_label} would admit traffic that unknown security group rules might allow")
            continue
        open_rules.append((sg_name, cand_rule))
        where = "anywhere" if cidr in ("0.0.0.0/0", "::/0") else cidr
        ev.append(f"security group {sg_name} allows {_fmt(proto, lo, hi)} from {where}")
        fixes.append(f"sg-ingress|sg:{sg_name}|{cidr}|{_fmt(proto, lo, hi)}")
    if best is Tri.NO:
        ev.append(f"{nacl_label} blocks inbound or return traffic from the internet")
        return Exposure(Tri.NO, evidence=ev)
    ev.append(f"{nacl_label} allows the traffic in and the replies out")
    ev.append("whether a service actually listens on the port is not assessed (assume-breach)")
    result = ip & route & best
    return Exposure(
        result=result,
        ports=sorted(set(open_ports)),
        evidence=ev,
        via_nodes=via,
        fix_keys=fixes,
        open_rules=open_rules,
        route_table_id=rt.id if rt else None,
    )
