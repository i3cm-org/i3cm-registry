# i3cm registry

**i3cm brings agentic work to systems of record.** AI agents are fast, flexible and productive. Business software has to be traceable, true to its data and reliable. i3cm joins the two. Every change is a transaction and creates a new version, nothing is overwritten, and every state can be traced and restored. That makes it safe to let agents work directly on the data a business depends on. The same base scales from one person's knowledge store to replacing an ERP.

**Agents work the way they already do.** Today's agents are at home with Unix tools and file systems: `ls`, `cat`, `grep`, `find`, editors and pipes. i3cm meets them there instead of inventing a protocol of their own. The data appears as a file system, and Unix tools read and write it, with the same rights and the same versioning as the API. Agents need no adapter and no training on a new interface, so they work at full speed; our current tests confirm this.

**From notes to an application — if you want one.** Agents like to work in plain Markdown files: notes, decisions, task lists. In i3cm such a working folder is data from the first line — every file is an object with a type and a history — and it can stay that way: flexible, changed by agents and people as the work requires. When a way of working has proven itself, it can be turned into an application with rights, checks and a user interface, while the files remain the same objects. An existing wiki is brought in with one tool, and a mere pile of documents is first turned into such a wiki the way agents already do well.

**Quickstart.** One command starts i3cm on your machine: `podman run --rm -it -v $XDG_RUNTIME_DIR/podman/podman.sock:/run/podman.sock ghcr.io/i3cm-org/i3cm-start:<version> up single`. Details, Docker, macOS and Windows, and the start prompts for agents are in [i3cm-start](https://github.com/i3cm-org/i3cm-start) ([start prompts](https://github.com/i3cm-org/i3cm-start/tree/main/prompts)).

**Under heavy development.** i3cm is young and moves fast. Interfaces, data formats and module contracts are not stable yet, and by design they will change until 1.0. Pin exact versions and expect breaking changes.

**Built with agentic software engineering.** Agents write most of the code, tests and documentation. People set the direction, make the decisions and are responsible for the result. Agents built on other models than the one that wrote a change review it, and every design decision is recorded.

**Free as a base, open for business.** We believe that base software like this should be free: it opens up many possibilities and leaves users in control of their own systems. That is why i3cm is open source under Apache-2.0. We invite everyone to contribute general-purpose modules as open source too, and we also want specialised software on top of i3cm to be offered under commercial licenses. Apache-2.0 allows both, and its explicit patent grant protects everyone who uses or contributes to i3cm.

**Contributions welcome.** Ideas, questions, bug reports and code are all welcome. Topics where help is especially wanted are collected in the [Discussions](https://github.com/i3cm-org/i3cm-base/discussions). The [documentation](https://github.com/i3cm-org/i3cm-base/tree/main/docs) explains the concepts.

**This repository** is the signed list of images and module packages that i3cm-start trusts.

## How the list is built

The list is a [TUF](https://theupdateframework.io/) repository. People and agents propose
entries by pull request on `main`; only the workflows of this repository sign, and they write
the signed state to the branch `tuf`. That nobody else writes `tuf` and that every change to
`main` is reviewed is enforced by the settings below, not by the workflows themselves.

```
main:  entries/images/<registry>/<path>/<version>.json   image by digest, with its roles
       entries/modules/<name>/<version>.json            module package: URL, SHA-256, length, signature
       entries/workers/<name>/<version>.json            worker package, same form
       entries/releases/<set>.json                      release set: images per role, modules, start range
       entries/keys/cosign-<n>.pub, keys/wasm-<n>.pub   public keys (cosign for images, ed25519 for packages)
       entries/reserved.json                            short names and module prefixes reserved for i3cm-org
       schema/entries.schema.json                       form of the JSON entries (description; the tool decides)
       tuf-config.json                                  public keys, thresholds and expiry of the four roles
       tools/tufrepo.py                                 the signing tool (python-tuf, pinned by hash), and its tests
tuf:   metadata/<n>.root.json  <n>.targets.json  <n>.snapshot.json  timestamp.json
       targets/<dir>/<sha256>.<name>                    every entry, by hash (consistent snapshots)
```

i3cm-start reads the list from `https://raw.githubusercontent.com/i3cm-org/i3cm-registry/tuf/`;
the first root, `metadata/1.root.json`, is built into its image.

| Workflow | When | What |
|---|---|---|
| `entries-check` | every pull request and push | the tests of the signing tool, and all checks of `tuf-publish` without any key |
| `network-check` | pull requests that change `tools/`, by hand | dry run of the network checks against a local registry and throwaway keys |
| `tuf-publish` | after a merge into `main` that changes `entries/`, by hand, or started by `tuf-timestamp` | checks the entries again, signs `targets`, `snapshot` and `timestamp` |
| `tuf-timestamp` | daily | signs a new `timestamp`, renews `snapshot` and `targets` before they expire, opens an issue when the root expires within 90 and within 60 days or the workflow fails twice in a row, and starts `tuf-publish` when entries on `main` are still unsigned |
| `tuf-root` | by hand | shows what the next root changes (before the approval), writes it (the first run: the first root and the first state), then signs the rest again under it |

The checks: strict JSON (no duplicate keys, no floating point numbers), exact fields per kind,
paths, image names in canonical form, references between entries, the bounds the reader in
i3cm-start applies; the image of i3cm-start is `own`, signed with cosign, and carries the role
`start` alone; each package lies under a prefix of `reserved.json`. Against every state ever
published: an image, module or worker target never changes (only `withdrawn` from `false` to
`true`; for anything else publish a new version), a changed release set needs a higher `serial`,
and serials never go back. With network access: the cosign signature of every own image by its
digest, every package and its signature (ed25519 over the SHA-256 of the package, against
`keys/wasm-<n>.pub`), and the packed size of every image per platform (`imageBytes`, read with
`skopeo`; never written by hand). A missing `cosign` or `skopeo` is an error.

| Role | Expires after | Signed |
|---|---|---|
| `root` | 365 days | by hand (`tuf-root`) |
| `targets` | 180 days | on every publication, and daily when less than 60 days are left |
| `snapshot` | 30 days | on every publication, and daily when less than 10 days are left |
| `timestamp` | 7 days | daily |

Each role has one ed25519 key. Release sets and image entries are written by hand today; that
the release workflow of the building repository proposes the image entry of a release by pull
request is planned. `summary` of a module entry (the catalog text) is planned as well; the
tool refuses it until it writes it itself.

### Settings this repository needs

The workflows read their secrets from the environment of the job; GitHub takes a secret of the
environment before a secret of the repository with the same name, so the workflows work the
same either way. The separation of the root key exists only once the secrets are where this
table puts them.

| Setting | Value |
|---|---|
| Visibility | public (the list is read without signing in) |
| Environment `tuf-root` | secrets `TUF_ROOT_KEY` (and `TUF_ROOT_KEY_NEXT` only while the root key changes); deployment branches: `main` only; required reviewer: the owner of the list |
| Environment `tuf-publish` | secrets `TUF_TARGETS_KEY`, `TUF_SNAPSHOT_KEY`, `TUF_TIMESTAMP_KEY`; deployment branches: `main` only |
| Secrets of the repository | none of the five above |
| Branch `main` | pull request with one approving review, review of code owners, no force push, no deletion |
| Branch `tuf` | no force push, no deletion; written only by the workflows (`github-actions` allowed to bypass), by no person |
| Actions | default workflow permissions: read (each workflow asks for what it needs) |

To check entries locally:

```sh
python3 -m venv .venv && .venv/bin/pip install --no-deps --require-hashes -r tools/requirements.txt
.venv/bin/python -I -m unittest discover -s tools -p 'test_*.py'
.venv/bin/python tools/tufrepo.py check --entries entries --offline
```

## `registry.json`

The earlier, unsigned dependency tree of i3cm modules: every released module with version,
required modules, the SHA-256 of its package, where package and signature are, and which signing
key (ed25519, hex) signed it. The operator's admin console of the kernel still reads it until it
reads the signed list.

License: Apache-2.0.
