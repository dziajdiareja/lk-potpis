"""QES signer: batch PAdES signing of PDFs with Serbian qualified certificates.

Layout (milestone M1, no GUI yet):

  resources  bundled files (CA certificates, font, PKCS#11 module) and app paths
  certs      which certificate signs, and the CA chain embedded with it
  stamp      the visible signature: caption, layout, placement
  protocol   newline-delimited JSON between the app and the signing worker
  backends   PKCS#11 access (real tokens) and a software key (tests only)
  worker     the child process that owns the module, the session and the PIN
  client     the parent's handle on a worker process
  devices    which signing devices are plugged in
  batch      output naming, atomic writes, error policy, audit records
  audit      the append-only signing log
  cli        command-line front end (python -m qessign)
"""

__version__ = "2.0.0"
