# Validation trust store

`serbian_roots.pem`: the CA certificates preflight trusts when it checks
signatures already in a document. They come from Serbia's Trusted List
(https://www.mit.gov.rs/TrustedList/TSL-RS.xml, signature-verified), as
merged on **2026-10-01**. That date is the snapshot date the app shows next
to "cannot verify" verdicts (see `SNAPSHOT`).

To refresh: extract the CA certificates from a newer, signature-verified
copy of the Trusted List, replace the file, and update `SNAPSHOT`.

The signing chain in `certs/` is trusted as well. Users can add roots
without a release by dropping `.pem` files into
`~/Library/Application Support/QESSigner/trust/`.
