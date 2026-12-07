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

## Verifying a release

Release tags (`v0.2.0` onwards) are signed with an SSH key held by the maintainer; its public key is in
[`.github/allowed_signers`](.github/allowed_signers). With git 2.34 or later:

```
git clone https://github.com/commandctrl/adf.git && cd adf
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers tag -v v0.2.0
```

A valid tag prints `Good "git" signature for commandctrl@users.noreply.github.com with ED25519 key SHA256:B43Alvc52ygOH8mc6Iqy62tAjTYprPZ06j6KXiIxK1I`.
Anything else - a missing signature, another key, another fingerprint - means the tag did not come from us.

The key file and this page live in the repository itself. For a copy that does not, the same key is registered as a
signing key on the maintainer's GitHub account, and GitHub marks the release tags **Verified**:

```
gh api users/commandctrl/ssh_signing_keys --jq '.[].key'
```
