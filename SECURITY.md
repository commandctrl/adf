# Security policy

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on
[commandctrl/adf](https://github.com/commandctrl/adf/security/advisories/new). Don't open a public issue for them.

Include the version or commit, what you did, what happened, and what you expected. We aim to acknowledge reports
within a week. Supported versions: the latest release on `main`.

Scope notes:
- Alert evidence is attacker-controlled by design; a way to make it execute, render as live markup or links in a
  notification channel, or escape the policy engine (for example an LLM proposal that changes severity downward or adds
  an action) is in scope.
- Bypassing a Suricata rule is a detection gap, not a vulnerability; please open a normal issue with a sample request.
