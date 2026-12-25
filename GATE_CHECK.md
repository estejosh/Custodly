# Write-gate check

2026-12-25, ichabod-grouchly-swarm, order o-claude-ai-josh-1797833367366-s
([custodly] chore: get custodly orders claimed on beastly, and let grouchly's
worker write in its custodly checkout).

A grouchly worker run whose session cwd is its ferryman order folder wrote this
file in custodly's own checkout and committed it on a branch. Before the
fleet-guard fix, every Write/Edit here was refused with "Touching another
project's folder (custodly). Confirm this is intended." The guard now allows the
project(s) the order being worked actually names, and still asks for any other
project's folder.
