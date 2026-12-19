# How code signing and timestamps work

In the app: **Orientation > How signing works**. This guide has the same content plus the sources.

## Summary

- **Certificate:** `CN=SecTechTalk r360 Code Signing`, named `r360-codesign` in the r360 Key Vault. Self-signed, RSA 3072,
  code-signing EKU, valid to 2029-10-26. Thumbprint `00000000000000000000000000000000000000F1`.
- **Key:** generated inside the Key Vault HSM (Premium, `RSA-HSM`), non-exportable. It can only sign a hash it is given.
- **Signer:** the "Sign and Verify" workflow in `your-org/remediations`, only on pushes to `main`, as the Entra app
  `r360-ci-signer` through GitHub OIDC (no secret). Its federated credential trusts only `refs/heads/main`. Its only Azure
  rights are Key Vault Crypto User on that key and Key Vault Certificate User on that certificate.
- **r360 never signs.** It verifies the signed artifact (`server/signing.mjs`) and publishes the exact signed bytes to
  Intune with `enforceSignatureCheck: true` (`server/intune.mjs`).

## Data flow

```
 SIGNING (CI, once per merge to main)
 ┌────────────┐ 1. SHA-256 of the script ┌───────────────────────┐
 │ jsign      │ ───────────────────────▶ │ Key Vault HSM         │
 │ (CI job)   │ ◀─────────────────────── │ r360-codesign key     │
 │            │ 2. RSA signature         │ (the key never leaves)│
 │            │                          └───────────────────────┘
 │            │ 3. SHA-256 of that       ┌───────────────────────┐
 │            │    signature ──────────▶ │ Timestamp authority   │
 │            │ ◀─────────────────────── │ DigiCert, else        │
 │            │ 4. token: "this hash     │ Sectigo, Microsoft,   │
 │            │    existed at <time>",   │ GlobalSign            │
 │            │    signed by the TSA     └───────────────────────┘
 └─────┬──────┘
       │ 5. signature + our certificate + TSA token appended to the script
       ▼    as "# SIG # Begin signature block"
 detect.ps1 / remediate.ps1 (signed) ─▶ artifact signed-<sha> ─▶ r360 verifies ─▶ Intune (one copy)

 CHECKING (on every PC, every run)
 Intune Management Extension downloads the same signed file ─▶ Windows checks:
   a. the script's hash matches the signature      (not edited)
   b. our certificate chains to the Trusted Root   (Intune profile 1)
   c. our certificate is in Trusted Publishers     (Intune profile 2, custom OMA-URI)
   d. the TSA token is valid and its time falls inside our certificate's validity
 all pass ─▶ the script runs      any fail ─▶ Intune reports an error, nothing runs
```

## Timestamps

A timestamp authority (TSA) is a notary for time. It receives only a hash of our signature, never the script or the key,
and returns an RFC 3161 token signed with its own certificate. Windows uses that token to ask "was the certificate valid
when this was signed?" instead of "is it valid today?", so scripts signed before 2029-10-26 keep running after it.

Any trusted TSA's token means the same thing, so `tools/Sign-RemediationPackage.ps1` tries DigiCert, then Sectigo, then
Microsoft, then GlobalSign, and uses the first that answers. A TSA "fails" only when its service is down, slow or
throttling. The run fails if none answers, and the Verify job rejects any script without a timestamp. The manifest
records which TSA stamped each script.

## Common questions

- **One copy or one per PC?** One signed file per script, stored once in Intune. Every PC checks the same bytes.
- **Signed copies in git?** No. Git holds unsigned source; r360 refuses a script that already has a signature block.
  Signed copies live in the CI artifact `signed-<commit>` (90 days) and in Intune.
- **Windows PCs outside Intune:** the signature works if our certificate is in Trusted Root and Trusted Publishers (for
  example by Group Policy); `AllSigned` enforces it. r360 does not deliver scripts there.
- **Linux:** Authenticode is Windows-only; PowerShell on Linux cannot check it and Linux does not enforce script
  signatures. Linux would need a detached signature from the same Key Vault key, checked with `openssl` before running,
  and its own bash scripts. Intune has no Remediations for Linux.
- **CI cannot run:** the merge produces no signed artifact, the change stops at Merged and Publish stays blocked.
  Published scripts keep running.

## Check it yourself (PowerShell on DEVICE02)

```powershell
$kv = gh variable get R360_KEYVAULT -R your-org/remediations
az keyvault certificate show --vault-name $kv -n r360-codesign --query "{thumbprint:x509ThumbprintHex, expires:attributes.expires}" -o table
```

On a PC that runs r360 remediations, check that both certificate stores hold the certificate:

```powershell
Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq '00000000000000000000000000000000000000F1' | Select-Object PSParentPath, Subject, NotAfter
```

Sources: `your-org/remediations` `.github/workflows/sign-and-verify.yml`, `tools/Sign-RemediationPackage.ps1`,
`tools/Verify-SignedPackage.ps1`; r360 `tools/New-R360CodeSigningCert.ps1`, `server/signing.mjs`, `server/certs.mjs`.
