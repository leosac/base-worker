# Leosac Credential Provisioning Base Worker - Changelog
## v1.26.0
### Added
- `Provisioning` namespace: `WorkerBundleReader` (`cps-worker-bundle/2` of Leosac Credential Provisioning Server, the `WorkerBundleEnvelope` of Server.Contracts: manifest signature checked against pinned public keys, ES256 or RS256, .NET 8+ only; template contents checked against their SHA-256) and `WorkerProvisioner<T>` (pulls the manifest with the worker's provisioning token and ETag and fetches only the template contents it does not have, or reads a downloaded file; applies templates, variants and keys as a whole, never an older bundle; `Immediate` or `WhenIdle`; `RequestSync` for a sync endpoint)
- Depends on Leosac.CredentialProvisioning.Core and Server.Contracts 1.30.0
- `WorkerBase.ApplyTemplates`, `RemoveTemplate` and `ActiveProcessCount`
