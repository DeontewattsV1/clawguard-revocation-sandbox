# Demo Payment Worker (Mock Audit Fixture)

Synthetic repository fixture for testing ClawGuard's read-only audit workflow.
Contains intentional low- and medium-severity hygiene patterns (e.g., `eval`, unpinned HTTP endpoint, TODO auth check) so the audit report produces concrete, reproducible findings with zero real secrets.
