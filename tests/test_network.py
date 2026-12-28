"""Reachability: public IP + route + security group + NACL must all line up."""

from __future__ import annotations

from conftest import inventory, nacl_entry, network

from pathbreaker.core.model import Tri
from pathbreaker.core.network import cidr_relation, instance_exposure, is_public_cidr


def exposure(**kw: object) -> Tri:
    inv = inventory(**network(**kw))  # type: ignore[arg-type]
    return instance_exposure(inv, inv.instances[0]).result


def test_all_open_is_confirmed() -> None:
    assert exposure() is Tri.YES


def test_no_public_ip() -> None:
    assert exposure(public_ip=False) is Tri.NO


def test_unknown_public_ip_is_possible() -> None:
    assert exposure(public_ip=None) is Tri.MAYBE


def test_no_route_to_igw() -> None:
    assert exposure(route=False) is Tri.NO


def test_main_route_table_default_is_local_only() -> None:
    inv = inventory(**network())
    inv.route_tables = []
    assert instance_exposure(inv, inv.instances[0]).result is Tri.NO
    inv.implicit_vpc_defaults = False  # live account with a route table we could not read
    assert instance_exposure(inv, inv.instances[0]).result is Tri.MAYBE


def test_security_group_from_private_range_only() -> None:
    assert exposure(sg_cidr="10.0.0.0/8") is Tri.NO


def test_security_group_from_narrow_public_range_is_possible() -> None:
    assert exposure(sg_cidr="198.51.100.7/32") is Tri.MAYBE


def test_ipv6_world_rule_is_possible_only() -> None:
    assert exposure(sg_cidr="::/0") is Tri.MAYBE


def test_no_ingress_rules() -> None:
    assert exposure(sg_cidr=None) is Tri.NO


def test_nacl_deny_all_inbound() -> None:
    assert exposure(nacl=[nacl_entry(100, "deny"), nacl_entry(100, "allow", egress=True)]) is Tri.NO


def test_nacl_private_allow_then_deny_internet() -> None:
    entries = [
        nacl_entry(100, "allow", cidr="10.0.0.0/16"),
        nacl_entry(200, "deny"),
        nacl_entry(100, "allow", egress=True),
    ]
    assert exposure(nacl=entries) is Tri.NO


def test_nacl_first_match_wins() -> None:
    allow_first = [
        nacl_entry(100, "allow", proto="tcp", ports=(443, 443)),
        nacl_entry(200, "deny"),
        nacl_entry(100, "allow", egress=True),
    ]
    deny_first = [
        nacl_entry(100, "deny", proto="tcp", ports=(443, 443)),
        nacl_entry(200, "allow"),
        nacl_entry(100, "allow", egress=True),
    ]
    assert exposure(nacl=allow_first) is Tri.YES
    assert exposure(nacl=deny_first) is Tri.NO


def test_nacl_blocks_return_traffic() -> None:
    entries = [nacl_entry(100, "allow"), nacl_entry(100, "deny", egress=True)]
    assert exposure(nacl=entries) is Tri.NO


def test_nacl_partial_ephemeral_return_is_possible() -> None:
    entries = [nacl_entry(100, "allow"), nacl_entry(100, "allow", egress=True, proto="tcp", ports=(1024, 2000))]
    assert exposure(nacl=entries) is Tri.MAYBE


def test_nacl_allows_other_port_only() -> None:
    entries = [nacl_entry(100, "allow", proto="tcp", ports=(22, 22)), nacl_entry(100, "allow", egress=True)]
    assert exposure(nacl=entries, port=443) is Tri.NO


def test_nacl_rule_for_part_of_attacker_range_is_possible() -> None:
    entries = [
        nacl_entry(100, "deny", cidr="198.51.100.0/25"),
        nacl_entry(200, "allow"),
        nacl_entry(100, "allow", egress=True),
    ]
    assert exposure(nacl=entries, sg_cidr="198.51.100.0/24") is Tri.MAYBE


def test_unknown_subnet_is_possible() -> None:
    inv = inventory(**network())
    inv.instances[0].subnet_id = None
    assert instance_exposure(inv, inv.instances[0]).result is Tri.MAYBE


def _unknown_sgs(**kw: object) -> Tri:
    inv = inventory(**network(**kw))  # type: ignore[arg-type]
    inst = inv.instances[0]
    inst.security_group_ids, inst.security_groups_unknown = [], True
    return instance_exposure(inv, inst).result


def test_unknown_security_groups_are_possible() -> None:
    assert _unknown_sgs() is Tri.MAYBE


def test_unknown_security_groups_still_blocked_by_nacl() -> None:
    assert _unknown_sgs(nacl=[nacl_entry(100, "deny"), nacl_entry(100, "allow", egress=True)]) is Tri.NO


def test_cidr_helpers() -> None:
    assert is_public_cidr("0.0.0.0/0") and is_public_cidr("8.8.8.8/32")
    assert not is_public_cidr("10.1.0.0/16") and not is_public_cidr("192.168.1.0/24")
    assert cidr_relation("0.0.0.0/0", "0.0.0.0/0") is Tri.YES
    assert cidr_relation("0.0.0.0/0", "10.0.0.0/8") is Tri.NO
    assert cidr_relation("198.51.100.7/32", "198.51.100.0/24") is Tri.YES
    assert cidr_relation("0.0.0.0/0", "198.51.100.0/24") is Tri.MAYBE
