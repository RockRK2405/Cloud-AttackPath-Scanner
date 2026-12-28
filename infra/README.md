# infra/

Example infrastructure that the PR check (`.github/workflows/pr-check.yml`) watches. It starts as
a copy of `scenarios/pr/base`. To see the check fail, open a PR that copies
`scenarios/pr/unsafe-public-app/main.tf` over `infra/main.tf`. To see it pass, use
`scenarios/pr/fixed-public-app/main.tf`.

These files are planned offline with placeholder credentials; they are never applied to AWS.
