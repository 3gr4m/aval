# Contributing

Thanks for your interest in Aval.

1. **Open an issue first** for anything bigger than a small fix, so we can agree on the approach.
2. **Keep the promise intact:** what the approver sees is exactly what is hashed and signed. A change
   to anything that goes into a hash (`src/core`) must keep the PWA, the server and the native
   clients in sync; the cross-language fixtures prove it (the fixtures test runs only where the
   native client sources are present).
3. **Run the build before sending a pull request:** `npm ci && npm run build` (typecheck, tests, PWA
   and server bundle).
4. **Write in English** (code, comments, docs, commit messages and UI).
5. **Licensing:** contributions are accepted under the license of the files they touch (see
   [README](README.md#licensing)). No CLA is required. A `Signed-off-by` line
   ([Developer Certificate of Origin](https://developercertificate.org/)) is welcome but optional.

Security issues: see [SECURITY.md](SECURITY.md), not the public issue tracker.
