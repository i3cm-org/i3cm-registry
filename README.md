# i3cm registry

The dependency tree of i3cm modules (DEC-128): `registry.json` lists every released module with
version, required modules, the SHA-256 of its package, where package and signature are, and which
signing key (ed25519, hex) signed it. The operator's admin console reads it, offers the modules
and installs packages after checking signature and checksum.

License: Apache-2.0.
