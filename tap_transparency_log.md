* TAP: TBD
* Title: Transparency logging of metadata
* Version: 0
* Last-Modified: 2026-12-17
* Author: James Carnegie
* Type: Standardization
* Status: Draft
* Content-Type: text/markdown
* Created: 2026-12-15

# Abstract

An attacker who holds a repository's online signing keys can sign metadata that
only some clients ever see. Detecting such a split view needs a public,
append-only record of published metadata. This TAP lets a repository record each
snapshot metadata file, and each metadata file that snapshot does not pin by
SHA-256 hash, in public transparency logs. Root metadata lists the logs, the
keys allowed to submit entries, and each log's witnesses and threshold. The
repository publishes a proof file next to each logged file, and clients verify
that proof offline before they trust the file. Monitors can then detect rogue
snapshot or targets metadata that a client accepts, provided that every listed
log requires witness co-signatures, enough of each log's witnesses are honest
and publish what they co-sign, and the repository checks the logs against its
own record of the statements it submitted.

Root names the type of every key, so a repository can move between algorithms,
including to post-quantum ones. This TAP defines log entries for Sigstore's
Rekor v2, for Sigsum and, provisionally, for idleaf-tlog, a draft format of the
Community Cryptography Specification Project (C2SP).

# Motivation

The specification recommends that every key except the timestamp and mirrors
keys is kept offline ([Key management and
migration](https://theupdateframework.github.io/specification/v1.0.37/#key-management-and-migration)).
Repositories that publish continuously keep more keys online. Under [PEP
458](https://peps.python.org/pep-0458/), one online key signs PyPI's timestamp,
snapshot and all 16,384 bin-n targets roles.

The [threat
model](https://theupdateframework.github.io/specification/v1.0.37/#threat-model-and-analysis)
accepts that after such a compromise "the best that can be done is to limit the
number of users who are affected". An attacker with online keys chooses those
users. The attacker serves rogue metadata through a compromised mirror, content
delivery network (CDN) or network position, while the repository itself serves
honest metadata. With hashed bins the online key is enough, because snapshot
lists only each bin's version, which [section
4.4](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-snapshot)
allows as long as "the repository MUST guarantee that VERSION alone
unambiguously identifies the metadata". A second `bin-0a3f.json` with the honest
version number and a malicious package is accepted against the honest snapshot.

A client cannot compare the metadata it receives with what other clients
receive, because each client sees only the metadata it downloads.

# Rationale

## Existing mechanisms

Each of these mechanisms has a limitation against split views by a key holder:

| Mechanism | Limitation |
|---|---|
| Auditor signatures in timestamp metadata, from the draft [TAP 16](tap16.md) | The repository cannot publish a timestamp until an auditor signs it[^taps134] |
| [TAP 4](tap4.md) multiple repository consensus | Most deployments have one repository |
| [TAP 3](tap3.md) multi-role delegations | Snapshot is outside any delegation |
| Mirrors | Mirrors serve the same signed metadata |
| An archive of every metadata version[^taps157] | The repository can show its archive differently to different readers |
| A hash chain of snapshots, from a withdrawn draft TAP[^taps157] | Detects split views only together with an append-only log or gossip |
| A public log of root changes[^python-tuf340] | Covers root only, and `N.root.json` replaced it |

## Transparency logs

A transparency log is an append-only Merkle tree that publishes signed
checkpoints of its size and root hash ([RFC
6962](https://www.rfc-editor.org/rfc/rfc6962)), in formats that C2SP specifies.
A witness co-signs a checkpoint only if it is consistent with the last one it
saw ([c2sp.org/tlog-witness](https://c2sp.org/tlog-witness@v1.1.0)), so an
honest witness co-signs only one branch of a forked log. If a log has n
witnesses and clients require co-signatures from t of them (the threshold), any
two sets of t witnesses share at least `2t-n`, so a fork needs the log key and
at least `2t-n` colluding witnesses. A threshold of n/2 or less lets the holder
of the log key alone fork the log, so a non-zero threshold has to be a majority.

## Choice of logged metadata

**Snapshot** records the version of every targets metadata file, so logging each
snapshot records each state of the repository.

**Files that snapshot does not pin by SHA-256 hash** each need their own entry,
because otherwise a second file with the same version, as in
[Motivation](#motivation), is accepted against the logged snapshot without any
new entry. [PEP 458](https://peps.python.org/pep-0458/) omits these hashes,
which matter only against a key holder who signs such a file ([Mercury
paper](https://theupdateframework.io/papers/prevention-rollback-attacks-atc2017.pdf)).
For a PEP 458 install of one package, with snapshot measured as canonical JSON
of the signed portion:

| Option | Snapshot size | Extra download per install | Log entries per upload |
|---|---|---|---|
| SHA-256 hashes for all bins in snapshot | about 2.0 MB | none | 1 |
| A log entry for each bin | about 0.57 MB | the proof file for the bin | 2 |

With PEP 458's one-day expiry, an entry per bin adds about 16,384 entries a day.

**Timestamp** is not logged, because it is re-signed when nothing has changed
and the snapshot it lists is logged.

**Root** is not logged, because root replaces every setting, including the
configuration, and clients could not accept a new root, even one that changes
the logs, if every listed log failed.

## Statements and proofs

Each entry commits to a statement of path, version and digest, because a
delegated targets file does not name its own role and some logs expose only a
hash of the submitted value. Published statements let any monitor attribute
entries, and find two entries for one path and version with different digests.

Clients fetch proofs from the repository like any other file, so a CDN can still
serve the whole repository[^taps134], and log operators cannot see which clients
fetch which metadata. Clients do not accept a signed promise of inclusion, such
as a Certificate Transparency signed certificate timestamp, because a holder of
the log key could issue one without adding the entry.

Proofs use
[c2sp.org/tlog-proof](https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-proof.md)
and are named by statement digest, because two paths can hold identical files.
Replacing a proof with another for the same statement lets the repository change
logs, witnesses or submitter keys without re-signing metadata, some of which is
signed with offline keys.

## Submitter keys

Each log requires signed entries and accepts its own algorithms. Signing entries
with TUF role keys would restrict the choice of logs, and could need one key
under two schemes, which [TAP 9](tap9.md) rules out. A dedicated submitter key
listed in root avoids both. Clients require a listed submitter key, because
monitors find the repository's entries by those keys.

## Algorithm agility

This TAP follows TUF, which is "not restricted to any particular signature
SCHEMEs" ([section
4.2.2](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-keys)).
Root names the algorithm of each key, as the signature type of a C2SP verifier
key, or as the keytype and scheme of a submitter key. Clients ignore types they
do not support, so later revisions and POUFs (Protocol, Operations, Usage and
Format documents, [TAP 11](tap11.md)) can add types without breaking older
clients.

A log or witness can have keys of several types. Under the hybrid rule, a client
checks every key it supports for that log or witness, because accepting any one
would make a forgery under the weakest type enough. A repository moves to a new
algorithm in the same way as to a new log or submitter key (see [Repository
operations](#repository-operations)).

## Choice of log kinds

C2SP leaves computing the leaf hash "application specific"
([c2sp.org/tlog-proof](https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-proof.md)).
This TAP therefore defines a log kind for each leaf format, and root declares
each log's kind, so an attacker cannot make a client read a leaf under another
kind. Clients support both stable kinds, so a repository can switch to either
when the other is unavailable. This TAP does not name a default log.

## Root configuration

The configuration is in root so that only holders of offline root keys decide
which logs and witnesses a client trusts, and holders of online keys cannot
switch a client into a different mode[^taps134]. Log and witness keys are C2SP
verifier keys (vkeys), because checkpoints are C2SP signed notes. They stay out
of root's `keys`, so they do not interact with TUF key IDs or with clients that
reject unknown key types. Each log has its own witnesses, and each witness is
one object with one or more keys, so it counts once towards the threshold,
following [c2sp.org/tlog-policy](https://c2sp.org/tlog-policy). A threshold of 0
is allowed for logs that have no production witnesses yet.

Root does not hold log URLs, because clients never contact a log and endpoints
change more often than root is signed. Monitoring URLs are in root so that
holders of online keys cannot redirect monitors. Turning logging off needs an
explicit value, because older tools drop unknown fields when they re-sign
metadata ([TAP 6](tap6.md)), and a dropped field then stops clients from
updating, which the repository notices.

# Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY" and "OPTIONAL" are to be
interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when, they
appear in all capitals. Section and step numbers refer to [version
1.0.37](https://theupdateframework.github.io/specification/v1.0.37/) of the
specification.

Conventions used:

* `||`: byte concatenation
* `0x__`: a byte value written in hexadecimal
* `HEX(x)`: the lowercase hexadecimal encoding of the bytes x
* `SHA-256(x)`, `SHA-384(x)`, `SHA-512(x)`: the hash of the bytes x with that
  function

## Terminology

* **Log**: a transparency log that uses RFC 6962 Merkle trees over SHA-256 and
  whose checkpoints can be written in the
  [c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint@v1.1.0) format.
* **Checkpoint**, **co-signature**, **witness**, **key name** and **key ID**: as
  defined in
  [c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint@v1.1.0),
  [c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature@v1.1.0),
  [c2sp.org/tlog-witness](https://c2sp.org/tlog-witness@v1.1.0) and
  [c2sp.org/signed-note](https://c2sp.org/signed-note@v1.1.0).
* **Witness checkpoint**: the checkpoint of a log that a witness serves at its
  monitoring URL, with that witness's co-signature.
* **Forked log**: a log that shows inconsistent histories to different readers.
* **Hidden branch**: entries that are covered by co-signed checkpoints and that
  the log does not serve to monitors, either one branch of a forked log or
  entries appended to a co-signed tree for some clients only.
* **Monitor**: a party that reads log entries and witness checkpoints and checks
  them against what the repository published.
* **Configuration**: the `transparency_log` field of the trusted root metadata.
* **Logging root**: a root version whose `transparency_log` field is valid and
  has `enabled` set to true. In the retention and monitoring rules, a logging
  root has expired once its expiry time is more than 30 days in the past,
  because clients can verify proofs late (see [First install and older
  roots](#first-install-and-older-roots)).
* **Latest root**: the newest root version that a monitor has accepted.
* **Submitter key**: a key listed in the configuration that signs log entries
  for this repository.
* **Supported keys**: the keys listed for one log or witness whose signature
  type the client or monitor supports, or the submitter keys whose keytype and
  scheme it supports, excluding the keys that [Unsupported
  keys](#unsupported-keys) describes. In a rule for the repository, they are the
  supported keys of a client that supports every log kind, signature type and
  submitter scheme that the root lists.
* **Hybrid rule**: a log or witness has signed (for a witness, co-signed) a
  checkpoint if it has at least one supported key and the checkpoint carries,
  for each of the log's or witness's supported keys, a signature that verifies
  under that key.
* **Satisfies the configuration**: a checkpoint does so if a listed log has
  signed it and at least that log's threshold of its witnesses have co-signed
  it, under the hybrid rule.
* **Verifies under a root**: in a rule for the repository, a proof does so if it
  verifies for a client that supports every log kind, signature type and
  submitter scheme that the root lists.
* **Current metadata**: the newest timestamp metadata that the repository
  publishes, and the snapshot and targets metadata it refers to directly or
  through snapshot.
* **Digest**: the SHA-256 hash of a metadata file exactly as the repository
  serves it, over the same bytes as the file's HASHES in METAFILES (sections
  [4.4](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-snapshot)
  and
  [4.6](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-timestamp)).
* **Log entry** (entry): one leaf of a log. Each entry under this TAP commits to
  one statement and to a submitter key's signature over it, in the format that
  the log's kind defines.
* **Statement** and **statement digest**: the text that a log entry commits to
  (see [Statements](#statements)), and its SHA-256 hash.
* **Entry digest** (E): the hash of a statement. Its hash function depends on
  the log kind and the submitter scheme.
* **Entry ID**: the value that identifies an entry to a monitor, as defined for
  each log kind.
* **Logged file**: a metadata file whose statement is in a log entry that is
  signed by a submitter key and included in a checkpoint that satisfies the
  configuration.
* **Split view**: different clients receiving different, validly signed metadata
  from the same repository, such as two files for the same path and version, or
  a file served only to some clients. Views that clients choose for themselves,
  as in the draft [TAP 13](tap13.md), are not split views.

## Overview

```mermaid
sequenceDiagram
    participant R as Repository
    participant L as Log
    participant W as Witnesses
    participant C as Client
    R->>R: publish the statement for snapshot.json version N
    R->>L: entry for the statement, signed by a submitter key
    L->>W: new checkpoint with a consistency proof
    W-->>L: co-signatures
    R->>L: fetch a checkpoint with enough co-signatures, and an inclusion proof
    R->>R: publish the proof file, N.snapshot.json, then timestamp
    C->>R: fetch timestamp, N.snapshot.json and the proof file
    C->>C: verify the proof against the configuration in root
```

This TAP changes root metadata ([section
4.3](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-root)),
adds files under `tlog/` ([section
3.1.2](https://theupdateframework.github.io/specification/v1.0.37/#metadata-files)),
and changes how the repository publishes metadata ([section
6.3](https://theupdateframework.github.io/specification/v1.0.37/#adding-updating-targets))
and how clients update (sections 5.3 to 5.6).

## Root metadata

The "signed" portion of root metadata MAY contain this field:

```
"transparency_log" : TRANSPARENCY_LOG
```

where `TRANSPARENCY_LOG` is an object of this form:

```
{
  "enabled" : ENABLED,
  ("logs" : [ LOG, ... ],
   "submitters" : [ KEY, ... ])
}
```

`LOG` is:

```
{
  "kind" : LOG_KIND,
  "vkeys" : [ VKEY, ... ],
  "witnesses" : [ WITNESS, ... ],
  "witness_threshold" : WITNESS_THRESHOLD
}
```

and `WITNESS` is:

```
{
  "name" : WITNESS_NAME,
  "vkeys" : [ VKEY, ... ],
  ("monitoring_url" : MONITORING_URL)
}
```

* `ENABLED`: a boolean, REQUIRED. If true, `logs` and `submitters` are REQUIRED.
  If false, logging is disabled, and the other fields MAY be present and are
  ignored.
* `LOG_KIND`: a string that identifies how entries in this log are formed and
  checked (see [Log kinds](#log-kinds)).
* `VKEY`: a verifier key string as defined in
  [c2sp.org/signed-note](https://c2sp.org/signed-note@v1.1.0#verifier-keys). Its
  signature type, the first byte of the decoded key data, determines the
  algorithm (see [Signature types](#signature-types)).
* `LOG.vkeys`: the keys the log signs checkpoints with. All of them MUST have
  the same key name, which is the log's origin.
* `LOG.witnesses` and `WITNESS_THRESHOLD`: the witnesses that co-sign this log's
  checkpoints, and the number t of them whose co-signatures a checkpoint needs,
  as an integer. With n witnesses, t MUST be 0, or greater than n/2 and not
  greater than n. `witnesses` MAY be empty, in which case t MUST be 0. A
  threshold of 0 is NOT RECOMMENDED. The same witness MAY be listed under more
  than one log.
* `WITNESS_NAME`: a string, the witness's cosigner name. Each key in
  `WITNESS.vkeys` MUST have this key name.
* `MONITORING_URL`: OPTIONAL. A string, the witness's monitoring URL, which is
  its monitoring prefix as defined in
  [c2sp.org/tlog-witness](https://c2sp.org/tlog-witness@v1.1.0). Clients MUST
  NOT use its value.
* `KEY`: a key object as defined in [section
  4.2.2](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-keys),
  with a keytype and scheme that some log kind lists for submitter keys. A
  submitter key MUST NOT have the same public key as a key in root's `keys`, a
  log key or a witness key.

A client MUST verify a submitter signature only under the scheme of the listed
submitter key, and MUST NOT fall back to another interpretation, as [TAP
9](tap9.md) and [TAP 21](tap21.md) require for metadata signatures.

### Validity

The field is invalid when `enabled` is missing or is not a boolean. When
`enabled` is true, the field is also invalid when any of the following holds:

* a field of the formats above, other than `monitoring_url`, is missing;
* a field this TAP defines has the wrong JSON type, including an element of
  `submitters` that is not an object with string `keytype` and `scheme` members
  and an object `keyval` member;
* `logs` or `submitters` is empty;
* the `vkeys` of a log or witness is empty, or contains a key whose name breaks
  the rules above;
* a witness has a key of a signature type that [Signature
  types](#signature-types) reserves for logs;
* two vkeys in the field have the same key name and key ID but differ in
  signature type or key data;
* two logs have the same origin;
* two witnesses of one log have the same name or the same public key;
* a threshold breaks the rule above;
* the same public key is used as both a log key and a witness key;
* one `vkeys` array lists the same public key twice;
* a vkey does not have the form `<name>+<key ID>+<key data>`, or breaks one of
  these rules:
  * the name is non-empty and does not contain `+`, a code point below U+0021,
    any of U+007F, U+0085, U+00A0, U+1680, U+2028, U+2029, U+202F, U+205F,
    U+3000 and U+FFFD, or a code point from U+2000 to U+200A or from U+D800 to
    U+DFFF;
  * the key ID is 8 lowercase hexadecimal digits;
  * the key data is at least one byte encoded in canonical standard base64 with
    padding.

The name rule excludes U+FFFD and lone surrogates, because some JSON decoders
replace a lone surrogate with U+FFFD and others keep it. A vkey is split at its
first two `+` characters, and the key data can contain further `+` characters.

These rules apply to every log, including logs of a kind the client does not
support. Two vkeys have the same public key when their key data after the
signature type is equal, whatever their signature types and whether or not the
client supports them. All clients therefore agree on whether the field is valid.
Members of `TRANSPARENCY_LOG`, `LOG` and `WITNESS` objects that this TAP does
not define are ignored, and preserved as [section
4](https://theupdateframework.github.io/specification/v1.0.37/#document-formats)
requires.

### Unsupported keys

A client compares each submitter key with every log and witness key in the
field, including keys of logs whose kind it does not support, and with every key
in root's `keys`, as raw public key bytes (see [Signature
types](#signature-types)). A match makes the submitter key unsupported. It does
not make the field invalid, because a client can decode a key only if it
supports its keytype.

A key whose data does not match its signature type, keytype or scheme is
unsupported, for example a key of the wrong length, a vkey whose key ID differs
from the one its signature type defines, a compressed point, or a key of the
wrong curve or parameter set. So are a log key of a signature type its kind does
not allow, and a key that breaks a rule that [Signature types](#signature-types)
gives for its type.

### Repository rules

Repositories SHOULD do the following:

* For each log and its witnesses, list every key whose signatures can appear in
  the log's proofs.
* List each witness's monitoring URL, and list only witnesses that serve recent
  checkpoints there.
* List at least two logs from independent operators, because clients stop
  updating once metadata that they need expires while every listed log is
  unavailable (see [Availability](#availability)).
* Re-sign and log metadata well before it expires, for the same reason.
* Choose witnesses run by independent operators where possible.
* List only logs with the same t and n, because the attacker chooses which
  listed log to use.
* Sign each entry with a submitter key whose scheme the log's kind marks as
  REQUIRED, because each file has one proof, and only clients that support the
  entry's scheme can verify it.
* Remove a log from root before it stops accepting new entries if the stop is
  announced, as for a Rekor shard, and otherwise as soon as it stops. While it
  stays listed with a threshold greater than 0, monitors report a stall for the
  log (see [Witness checks](#witness-checks)) once its witnesses stop co-signing
  its final checkpoint, and a stall that an attack causes produces the same
  report.

[Signature types](#signature-types) adds recommendations on key types.

A repository MUST NOT list a log key whose signatures cannot appear in the log's
proofs, because proofs from that log then do not verify under the root, and, if
the log's threshold is greater than 0, monitors that support the key's type
report a permanent stall for the log. It SHOULD NOT list, for a log, a witness
key whose co-signatures cannot appear in that log's proofs, because the witness
then stops counting towards that log's threshold for clients and monitors that
support the key's type.

Repositories MUST NOT delegate to role names that begin with `tlog/`, or that
equal a top-level role name, while logging is enabled, because these would
collide with the `tlog/` paths and with the statement paths of top-level files.

### Example

The example below lists one log for brevity. Its witness keys are illustrative,
and ML-DSA-44 vkeys are shown as placeholders:

```json
{
  "transparency_log": {
    "enabled": true,
    "logs": [
      {
        "kind": "rekor-v2",
        "vkeys": [
          "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO"
        ],
        "witnesses": [
          {
            "name": "witness1.example.org",
            "vkeys": [
              "witness1.example.org+cc518da3+BFZUJK0YAX6lly4jYIemDCmq17gcj0ufH+CtremWj3+2",
              "witness1.example.org+<key ID>+<ML-DSA-44 key>"
            ],
            "monitoring_url": "https://witness1.example.org"
          },
          {
            "name": "witness2.example.net",
            "vkeys": [
              "witness2.example.net+db30f883+BFJAhwX+2eZvpmd5beUrj8D9FkHywVLdAuNnmZeXkKkF",
              "witness2.example.net+<key ID>+<ML-DSA-44 key>"
            ],
            "monitoring_url": "https://witness2.example.net"
          },
          {
            "name": "witness3.example.com",
            "vkeys": [
              "witness3.example.com+d5281c5a+BJFoL8ThrNJRA90SIdUGPPv5VvZ+/AMkBef7YIlWkcw2",
              "witness3.example.com+<key ID>+<ML-DSA-44 key>"
            ],
            "monitoring_url": "https://witness3.example.com"
          }
        ],
        "witness_threshold": 2
      }
    ],
    "submitters": [
      {
        "keytype": "ecdsa",
        "scheme": "ecdsa-sha2-nistp384",
        "keyval": { "public": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" }
      }
    ]
  }
}
```

## Logged metadata

While logging is enabled, the repository MUST log:

* every version of snapshot metadata that it publishes; and
* every version of every metadata file that snapshot lists without a `sha256`
  hash in HASHES. This includes top-level and delegated targets metadata, and
  the rotate files of [TAP 8](tap8.md) and [TAP 20](tap20.md).

A file that snapshot lists with a `sha256` hash does not need its own entry,
because the logged snapshot pins it and the client checks that hash, in [step
5.6.2](https://theupdateframework.github.io/specification/v1.0.37/#update-targets)
for a downloaded file and in [the new step after step
5.6.4](#update-the-targets-role-56) for a stored one.

The repository MUST NOT log two different files with the same path and version
under submitter keys that one root version lists together. If logging fails and
the repository has to sign a file again, it MUST increase the version, because
the first file may have been logged even though the log did not return a proof.
A repository that resets any version number, for example after recovering from a
compromise, MUST first replace all of its submitter keys in one root version,
with keys that are not in any earlier root version, so that entries under the
old keys and entries under the new keys never share a root version. If the
repository serves the same metadata in more than one encoding, for example
during a move to another signature wrapper (the draft [TAP 17](tap17.md)), each
encoding has its own path, and each that needs logging MUST be logged.

## Statements

The statement for a metadata file is these four lines, each ended by a single
line feed:

```
tuf-transparency-log/v1
path PATH
version VERSION
sha256 HEX(D)
```

* `PATH` is the METAPATH under which the referring metadata lists the file, for
  example `snapshot.json` in timestamp metadata or `bin-0a3f.json` in snapshot
  metadata. A repository MUST NOT list a path that contains an ASCII control
  character (U+0000 to U+001F or U+007F), U+FFFD or a code point from U+D800 to
  U+DFFF while logging is enabled.
* `VERSION` is the file's version in ASCII decimal, without leading zeros.
* `D` is the digest of the file.

The statement is encoded in UTF-8. PATH is the METAPATH string as decoded from
JSON, without Unicode normalisation.

## Repository layout

For each logged file with digest D and statement digest S, the repository
publishes these files relative to the metadata base URL:

* `tlog/HEX(S).tlog-proof`: the proof file. The repository MUST publish a proof
  for every file that current metadata refers to and that needs one. It MAY
  replace a proof with another proof for the same statement that verifies under
  every logging root among the current root and any root it is about to publish.
  For a root that replaces every submitter key, or the timestamp or snapshot
  keys (see [Repository operations](#repository-operations)), the replacement
  MUST verify under the new root and need not verify under the old one. Because
  a replaced proof keeps its name, the repository SHOULD NOT let caches treat
  proof files as immutable, and SHOULD purge cached copies when it replaces a
  proof.
* `tlog/HEX(ID).tlog-statement`: the statement, where ID is the entry ID. The
  repository MUST publish it for every entry it submits.
* `tlog/HEX(D).EXT`: a copy of the logged file, where EXT is the metadata
  extension, for example `json`. The repository SHOULD publish it.
* `tlog/HEX(SHA-256(signature)).tlog-signature`: the signature file, holding an
  entry's submitter signature. For the `idleaf-draft` kind, the repository MUST
  publish one for each entry, because the leaf holds only the signature's hash
  and the log may discard the signature after its retention period.

The repository MUST keep each entry's statement, and its signature file if it
has one, available until every logging root that lists the entry's submitter key
has expired. It SHOULD keep them for as long as the logs keep the entries, so
that monitors that start late can check them. It MUST NOT list a submitter key
in a logging root unless it serves the statement, and the signature file if
there is one, for every entry that it has logged under that key. It SHOULD keep
proof files and copies available at least until the logged file expires, and
SHOULD keep copies of snapshot metadata for as long as it keeps statements.

Mirrors that serve metadata MUST also serve `tlog/`, and `metacontent` patterns
in mirrors metadata ([section
4.7](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-mirrors))
MUST match the files under `tlog/`.

The proof file MUST follow
[c2sp.org/tlog-proof](https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-proof.md)
as of commit `09f3e51`, with these constraints:

* the `extra` line carries the submitter signature, base64-encoded as tlog-proof
  requires;
* the checkpoint has no extension lines;
* the inclusion proof binds the entry's leaf to that checkpoint.

This TAP pins a commit because the tlog-proof specification is untagged. The
`c2sp.org/tlog-proof@v1` line that starts each proof names the format version
that this commit defines.

The repository SHOULD leave out signature lines from keys that are not in the
current root or in a root it is about to publish, so that the size of a proof
depends only on the configuration.

## Repository operations

After signing each file that needs logging (step 3 of sections
[6.3.1](https://theupdateframework.github.io/specification/v1.0.37/#update-targets-metadata)
and
[6.3.2](https://theupdateframework.github.io/specification/v1.0.37/#update-snapshot-metadata),
or the equivalent for a rotate file), the repository:

1. Computes the digest D, the statement and the statement digest S.
2. Chooses a log and a submitter key listed together in the current root or,
   when the current root is not a logging root or for the roots described after
   the flowchart, in a root it is about to publish, and creates and signs an
   entry as the log's kind defines.
3. Publishes the statement under the entry ID, the signature file if the kind
   needs one, and any copy `tlog/HEX(D).EXT`, so that monitors find them as soon
   as the entry appears.
4. Submits the entry. If the repository then uses another log or submitter key
   instead, it also publishes what step 3 publishes for the new entry.
5. Obtains, as the log's kind defines, a checkpoint from that log that includes
   the entry, and an inclusion proof against it, so that the proof file verifies
   under that root. If the checkpoint returned at submission has too few
   co-signatures, the repository waits for a later one.
6. Writes `tlog/HEX(S).tlog-proof`.

The repository MUST NOT publish a file that needs logging under any filename
from which clients fetch it, or metadata that refers to it, before a proof file
for it that verifies under the current root is available. If the repository
cannot obtain a suitable checkpoint from any listed log, it MAY continue to
re-sign timestamp for the last published snapshot until that snapshot expires,
so clients keep receiving fresh metadata while new snapshots are held back.

Before publishing a root that changes the configuration, the repository MUST
make sure that every file that current metadata refers to, and that needs a
proof under either root, has a proof that verifies under every logging root
among the current and new roots. One checkpoint can carry co-signatures from
both sets of witnesses. Except for the roots described after the flowchart, a
move to a new submitter key, or to a new log such as a new Rekor shard, takes
two root versions. The repository SHOULD wait until caches and mirrors no longer
serve the old proofs before it publishes the root that removes the old log or
key.

```mermaid
flowchart TD
    A["Root N lists the old log or key"] --> B["Publish root N+1, which lists the old and the new"]
    B --> C["Log current metadata again with the new log or key, and replace its proofs"]
    C --> D["Wait until caches and mirrors stop serving the old proofs"]
    D --> E["Publish root N+2 without the old log or key"]
```

The rule that proofs verify under both roots does not apply to a root that
replaces every submitter key, or that replaces the timestamp or snapshot keys,
because a compromised key has to be removed from root at once. For such a root,
the repository SHOULD log the files that current metadata refers to under the
submitter keys of the new root before it publishes that root. It then publishes
the new root, the metadata signed under it, and proofs that verify under it, as
close together as it can. Clients update root before they check proofs, so a
client that fetches some of these files before the others fails until it can
fetch all of them.

Submitter keys MUST be used only to sign log entries under this TAP. They MUST
be used by one repository only, because statements do not name the repository.
They are online keys and SHOULD be protected in the same way as the timestamp
key.

## Client workflow

These changes apply while the configuration has `enabled` set to true, except
for the checks on roots, which apply to every root.

```mermaid
flowchart TD
    R["5.3: check transparency_log in each new root"] --> T["5.4: an unchanged timestamp does not end the cycle while its snapshot lacks a verified proof"]
    T --> S["5.5: verify the proof for the new snapshot"]
    S --> G["5.6: verify proofs for files in snapshot's list that it does not pin by SHA-256 hash"]
    R -- "field removed or invalid" --> X["Discard the new root and abort"]
    S -- "proof fails" --> Y["Reject the file and report that it is not logged"]
    G -- "proof of a downloaded file fails" --> Y
```

A client MUST NOT trust snapshot metadata, or a file that the trusted snapshot
lists without a `sha256` hash in HASHES, unless it has verified a proof for that
file under the current configuration. This includes files loaded from local
storage. Clients SHOULD store each verified proof file next to the metadata it
covers and verify it again, offline, whenever they load that metadata. If a
stored snapshot's proof fails, its version numbers remain the reference for the
rollback check in [step
5.5.5](https://theupdateframework.github.io/specification/v1.0.37/#update-snapshot).

### Update the root role (5.3)

**New step after [step
5.3.5](https://theupdateframework.github.io/specification/v1.0.37/#update-root):
check the transparency log field.** For each new root version N+1:

* If version N contains `transparency_log` and version N+1 does not, discard
  version N+1, abort the update cycle, and report the removal.
* If version N+1 contains an invalid `transparency_log` field, discard it, abort
  the update cycle, and report the failure.

A client that rejects a root this way retries the same version on the next
cycle, and the repository recovers by publishing a corrected version N+1. If the
trusted root loaded in [step
5.2](https://theupdateframework.github.io/specification/v1.0.37/#load-trusted-root)
contains an invalid field, the client MUST NOT update or use snapshot or targets
metadata until a valid root replaces it.

### Update the timestamp role (5.4)

**Change to [step
5.4.3.1](https://theupdateframework.github.io/specification/v1.0.37/#update-timestamp).**
If the new timestamp has the same version as the trusted timestamp, but the
client does not hold both the snapshot version that the trusted timestamp lists
and a proof for it that verifies under the current configuration, the client
does not abort the update cycle. It continues at step 5.4.4 with the trusted
timestamp, and then updates snapshot in step 5.5. A root update that changes the
configuration can lead to this case, and so can a snapshot whose proof failed on
an earlier cycle after step 5.4.5 persisted the timestamp.

### Update the snapshot role (5.5)

**New step after [step
5.5.4](https://theupdateframework.github.io/specification/v1.0.37/#update-snapshot):
check that snapshot is logged.** Verify the proof for the new snapshot metadata
file, with PATH the METAPATH under which timestamp lists snapshot. If
verification fails, discard the new snapshot metadata, abort the update cycle,
and report that the snapshot is not logged, which may indicate a split view.

### Update the targets role (5.6)

**New step after [step
5.6.4](https://theupdateframework.github.io/specification/v1.0.37/#update-targets):
check that targets metadata is logged.** If the trusted snapshot lists this file
without a `sha256` hash in HASHES, verify its proof, with PATH the METAPATH
under which snapshot lists the file. If verification fails, discard the file,
abort the update cycle, and report that it is not logged.

The same check applies to each delegated targets metadata file in step 5.6.7, to
any other file the client fetches from snapshot's list, such as a rotate file,
and to targets metadata that the client takes from local storage, including
after step 5.4.3.1 ends the update cycle. A stored file whose version differs
from the one the trusted snapshot lists, whose SHA-256 hash differs from a
`sha256` hash that the trusted snapshot lists for it, or whose proof fails, is
treated as absent. The client fetches it again as in steps 5.6.1 to 5.6.6 or
step 5.6.7, which apply this check to the new file. A downloaded delegated file
that fails the check cannot be validated, so the client reports that the file is
not logged and, as step 5.6.7 specifies, ends the search and reports that the
target cannot be found.

### Proof verification

To verify that a metadata file with path PATH, version VERSION and digest D is
logged:

1. **Build the statement** from PATH, VERSION and D, and compute the statement
   digest S. Verification fails if PATH contains a character that
   [Statements](#statements) forbids: an ASCII control character, U+FFFD or a
   code point from U+D800 to U+DFFF. Every client then rejects the same paths,
   including clients whose JSON decoder replaces a lone surrogate with U+FFFD.
2. **Obtain the proof** for S, either from storage or by downloading
   `tlog/HEX(S).tlog-proof`, reading at most P bytes. If a stored proof fails a
   later step, download the proof and verify it once more. The authors of the
   application set P. A P of 64 KB leaves room for post-quantum proofs, because
   a proof with an ML-DSA-44 log key, five witnesses with both key types and an
   `idleaf-draft` entry is about 25 KB.
3. **Parse the proof** as defined in
   [c2sp.org/tlog-proof](https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-proof.md),
   and its checkpoint as a
   [c2sp.org/signed-note](https://c2sp.org/signed-note@v1.1.0) containing a
   [c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint@v1.1.0). Call the
   checkpoint's origin `origin`, its tree size `size` and its root hash `root`.
   Verification fails for a proof that does not parse, a checkpoint with
   extension lines, or a note with two signature lines that have the same key
   name and key ID. Extension lines are not allowed, because some co-signature
   types do not cover them.
4. **Check the log signature** on the checkpoint. The selected log is the listed
   log of a supported kind whose origin equals `origin`. Verification fails if
   there is none, if its origin breaks a rule of its kind, such as the origin
   rule of `sigsum-v1`, or if it has not signed the checkpoint under the hybrid
   rule.
5. **Count the witnesses** that co-signed the checkpoint, using the selected
   log's witnesses and threshold. A witness counts once if it has co-signed the
   checkpoint under the hybrid rule. Co-signatures are verified as
   [c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature@v1.1.0)
   defines. A client MAY treat a co-signature whose timestamp is later than the
   fixed update start time, plus an allowance for clock skew, as invalid. The
   authors of the application set the allowance, for example to 5 minutes.
   Co-signature timestamps are not used otherwise.
   [c2sp.org/signed-note](https://c2sp.org/signed-note@v1.1.0) says that when a
   known key's signature fails, "clients SHOULD reject the whole note". This TAP
   keeps the note valid instead, so that one faulty witness cannot block
   updates. If fewer witnesses count than the threshold, verification fails.
6. **Compute the leaf hash** from the statement, the `extra` line and the
   supported submitter keys, as defined for the selected log's kind. If the
   kind's checks fail, verification fails.
7. **Check inclusion** by verifying the inclusion proof for the leaf hash at the
   proof's index against `size` and `root`, as defined in [RFC 9162 section
   2.1.3.2](https://www.rfc-editor.org/rfc/rfc9162#section-2.1.3.2).

If every step succeeds, the file is logged.

## Signature types

This TAP uses these vkey signature types:

| Signature type | Type byte | Used by |
|---|---|---|
| Ed25519 signature | `0x01` | Logs only |
| Ed25519 checkpoint cosignature | `0x04` | Logs and witnesses |
| ML-DSA-44 checkpoint cosignature | `0x06` | Logs and witnesses |

ML-DSA-44 signatures in this TAP are pure ML-DSA as defined in [FIPS
204](https://csrc.nist.gov/pubs/fips/204/final), with an empty context string.
An ML-DSA-44 key whose key name, or whose log's origin, is longer than the 255
bytes that the signed message can encode is unsupported.

The raw public key bytes compared under [Unsupported keys](#unsupported-keys)
are the 32-byte key for Ed25519, the curve and uncompressed point for ECDSA, and
the 1,312-byte encoded key for ML-DSA-44.

Repositories SHOULD do the following:

* For submitter keys, use a post-quantum scheme where a listed log kind accepts
  one, subject to the SHOULD NOT in [idleaf-draft](#idleaf-draft). Otherwise use
  ECDSA P-384 where the kind accepts it, as `rekor-v2` does.
* Unless every client supports the ML-DSA-44 checkpoint cosignature type, log
  each file in a log that has an Ed25519 key, and rely on co-signatures from at
  least t of its witnesses that have one, because each file has one proof.
* For each log, keep the number of its witnesses without a supported ML-DSA-44
  key below `2t-n`, subject to the SHOULD NOT on witness keys in [Repository
  rules](#repository-rules), so that the detection property and the stall
  protection hold against a quantum attacker while no witness colludes, under
  the conditions in [Mixed key types](#mixed-key-types).

## Log kinds

Each log kind defines:

* the signature types it allows for log keys, and any rule on a log's origin;
* the keytypes and schemes of its submitter keys, and which schemes are REQUIRED
  for clients that support the kind;
* the entry digest E, how E and a submitter signature form an entry, and the
  entry ID;
* what the `extra` line of a proof carries, and how a client computes the leaf
  hash from it, the statement and the supported submitter keys;
* how the repository obtains inclusion proofs and a checkpoint in the C2SP
  format;
* how a monitor selects the repository's entries.

The subsections below define `rekor-v2`, `sigsum-v1` and the provisional
`idleaf-draft`. A POUF MAY define others.

Clients MUST support the `rekor-v2` and `sigsum-v1` kinds, and MAY support
`idleaf-draft`. A client that supports a log kind MUST support each submitter
scheme that the kind marks as REQUIRED. Clients MUST support the Ed25519
signature type and the Ed25519 checkpoint cosignature type, and SHOULD support
the ML-DSA-44 checkpoint cosignature type (see [Signature
types](#signature-types)).

### rekor-v2

This kind covers logs that implement the Rekor v2 API
([sigstore/rekor-tiles](https://github.com/sigstore/rekor-tiles)) with
`hashedrekord` entries, including Sigstore's public-good instance.

* **Log keys**: of any type in [Signature types](#signature-types). The key name
  is the log's origin, for example `log2025-1.rekor.sigstore.dev`.
* **Submitter keys**: keytype `ecdsa`, with `keyval.public` the PEM encoding of
  a DER-encoded SubjectPublicKeyInfo (SPKI) with a named curve and an
  uncompressed point, and one of these schemes:

  | Submitter scheme | Client support | Curve and hash | E | `data.algorithm` | `verifier.keyDetails` |
  |---|---|---|---|---|---|
  | `ecdsa-sha2-nistp384` | REQUIRED | P-384, SHA-384 | `SHA-384(statement)` | `SHA2_384` | `PKIX_ECDSA_P384_SHA_384` |
  | `ecdsa-sha2-nistp256` | REQUIRED | P-256, SHA-256 | `SHA-256(statement)` | `SHA2_256` | `PKIX_ECDSA_P256_SHA_256` |
  | `ecdsa-sha2-nistp521` | OPTIONAL | P-521, SHA-512 | `SHA-512(statement)` | `SHA2_512` | `PKIX_ECDSA_P521_SHA_512` |

  Signatures are DER-encoded ECDSA signatures. [Section
  4.2.2](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-keys)
  of the specification defines only `ecdsa-sha2-nistp256`. This TAP defines the
  other two schemes as in the table, which matches the definitions
  securesystemslib uses for metadata signatures. The tuf-conformance test suite
  covers `ecdsa-sha2-nistp384` but not `ecdsa-sha2-nistp521`.
* **E**: as in the table.
* **Submission**: a `hashedrekord` v0.0.2 request in which `digest` is E, the
  signature is the submitter key's ECDSA signature with E as the message hash,
  `verifier.publicKey.rawBytes` is the DER encoding of the submitter key's SPKI,
  taken unchanged from its PEM, and `verifier.keyDetails` is the value from the
  table. Rekor derives `data.algorithm` from `verifier.keyDetails`.
* **Extra**: the DER-encoded ECDSA signature.
* **Entry ID**: E.
* **Entry selection**: by public key.
* **Inclusion proofs**: computed from the log's tiles, as defined in
  [c2sp.org/tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0).

To compute the leaf hash, the client:

1. Decodes the `extra` line to the signature. If there is no `extra` line, the
   check fails.
2. For each supported submitter key with a scheme in the table, computes E with
   that scheme's hash and checks whether the signature verifies, with E as the
   message hash. If no key verifies, the check fails. The first key that
   verifies is used below.
3. Builds the entry body B: the JSON object below, serialised as defined in [RFC
   8785](https://www.rfc-editor.org/rfc/rfc8785), with `<ALGORITHM>` and
   `<KEY DETAILS>` taken from the table for the key's scheme, and the other
   values in angle brackets in standard base64 with padding.

   ```json
   {
     "apiVersion": "0.0.2",
     "kind": "hashedrekord",
     "spec": {
       "hashedRekordV002": {
         "data": { "algorithm": "<ALGORITHM>", "digest": "<E>" },
         "signature": {
           "content": "<signature>",
           "verifier": {
             "keyDetails": "<KEY DETAILS>",
             "publicKey": { "rawBytes": "<SPKI of the submitter key>" }
           }
         }
       }
     }
   }
   ```

4. Computes the leaf hash as `SHA-256(0x00 || B)`.

The client builds B instead of reading it from the proof, so that the log cannot
serve an alternative encoding of the entry. B is the body that Rekor returns as
`canonicalizedBody`. The entry at index 253756016 of
`log2025-1.rekor.sigstore.dev` is a P-384 test entry whose body is built this
way.

Rekor obtains witness co-signatures itself and includes them in the checkpoints
it publishes. It answers a submission only once a checkpoint that includes the
entry is published
([CLIENTS.md](https://github.com/sigstore/rekor-tiles/blob/cd757451195c1c9b67fc716e6e71905ceb939145/CLIENTS.md)).

### sigsum-v1

This kind covers logs that implement the [Sigsum log protocol
v1](https://git.glasklar.is/sigsum/project/documentation/-/blob/log.md-release-v1.0.0/log.md).

* **Log keys**: of the Ed25519 signature type. The key name MUST be the origin
  `sigsum.org/v1/tree/HEX(SHA-256(K))`, where K is the log's 32-byte public key,
  and clients MUST check this.
* **Submitter keys**: keytype `ed25519` and scheme `ed25519`, with
  `keyval.public` the 64-character hexadecimal public key, as in [section
  4.2.2](https://theupdateframework.github.io/specification/v1.0.37/#file-formats-keys).
  The scheme is REQUIRED for clients that support this kind.
* **E**: `SHA-256(statement)`.
* **Submission**: an `add-leaf` request whose `message` is E. The log computes
  `checksum` as `SHA-256(E)`. The signature is the Ed25519 signature of a
  submitter key over `"sigsum.org/v1/tree-leaf" || 0x00 || checksum`.
* **Extra**: the 64-byte signature.
* **Entry ID**: `checksum`.
* **Entry selection**: by `key_hash`, defined below.
* **Inclusion proofs**: obtained from the log's `get-inclusion-proof` endpoint,
  for the tree size of the checkpoint the repository uses and the entry's leaf
  hash. Sigsum v1 logs do not serve tiles.
* **Checkpoint**: the Sigsum tree head written as a signed note. A Sigsum tree
  head is signed over the same bytes as a tlog-checkpoint, and a Sigsum
  co-signature over the same bytes as an Ed25519 checkpoint cosignature. The
  repository writes the log signature line with the key name and key ID of the
  log's key and the 64-byte signature. It writes each co-signature line with the
  key name and key ID of the witness's key, followed by the timestamp as an
  8-byte big-endian integer and the 64-byte signature. If the log serves C2SP
  checkpoints, the repository MAY use one instead of converting a tree head.

To compute the leaf hash, the client:

1. Decodes the `extra` line, which MUST be exactly 64 bytes, to the signature.
2. Computes E and `checksum`.
3. Finds a supported submitter key with scheme `ed25519` for which the signature
   verifies over `"sigsum.org/v1/tree-leaf" || 0x00 || checksum`. If there is
   none, the check fails.
4. Computes `key_hash` as the SHA-256 hash of that key's 32-byte public key.
5. Computes the leaf hash as
   `SHA-256(0x00 || checksum || signature || key_hash)`.

Under this TAP, ML-DSA-44 co-signatures on a Sigsum log's checkpoints can appear
in a proof only through a C2SP checkpoint that the log serves, because the
conversion above handles only Ed25519 co-signatures (see [Repository
rules](#repository-rules)).

### idleaf-draft

This kind is provisional. It covers logs that implement the identity-based leaf
format of [C2SP#244](https://github.com/C2SP/C2SP/pull/244) at commit
[`0ce4c62`](https://github.com/Hayden-IO/C2SP/blob/0ce4c6266c9084f3c7eeabb5409d74d3bf634824/idleaf-tlog.md),
with ML-DSA-44 public key credentials, such as the experimental identity log of
Sigstore's post-quantum Rekor instance. The format may change before C2SP merges
it, and Rekor describes its identity log as unstable. The kind is to be replaced
with a stable kind, or removed, before this TAP is Accepted.

A repository SHOULD NOT log files in an `idleaf-draft` log unless every client
it serves supports the kind, for example in a prototype, because a client that
lacks the kind cannot verify those files. A repository that lists such a log
SHOULD also list a log of a stable kind, so that it can log its files again if
the format changes.

* **Log keys**: of any type in [Signature types](#signature-types). The key name
  is the log's origin.
* **Submitter keys**: keytype `idleaf-ml-dsa` and scheme
  `idleaf-draft-ml-dsa-44`, both defined by this TAP and REQUIRED for clients
  that support this kind. `keyval.public` is the PEM encoding of a DER-encoded
  SPKI for an ML-DSA-44 key, as defined in [RFC
  9881](https://www.rfc-editor.org/rfc/rfc9881), and the SPKI's algorithm MUST
  be ML-DSA-44. The keytype is separate from [TAP 21](tap21.md)'s `ml-dsa`,
  whose schemes are fixed and sign TUF metadata, so that a key cannot be read
  under the other's rules. `owner` is the 1,312-byte public key in the SPKI's
  `subjectPublicKey` BIT STRING, after its leading unused-bits octet, which MUST
  be zero.
* **Owner hash**: `owner_hash` is `SHA-256(0x06 || owner)`, where `0x06` is the
  ML-DSA-44 receipt type of idleaf-tlog.
* **E**: `SHA-256(statement)`.
* **Leaf**: `0x01 || owner_hash || SHA-256(E) || SHA-256(signature)`, without
  name-value pairs. `0x01` is the leaf format version.
* **Signature**: an ML-DSA-44 signature by a submitter key over
  `"c2sp.org/idleaf-tlog" || 0x00 || prefix`, where `prefix` is
  `0x01 || owner_hash || SHA-256(E)`.
* **Submission**: the request carries E as `message`, the owner bytes as the
  public key, `"ML_DSA_44"` as the algorithm, and the signature. It does not
  carry name-value pairs. Rekor's identity log returns a tlog-proof without an
  `extra` line when there are no name-value pairs, and the repository adds an
  `extra` line with the signature.
* **Extra**: the 2,420-byte ML-DSA-44 signature.
* **Entry ID**: `SHA-256(E)`.
* **Entry selection**: by `owner_hash`.
* **Inclusion proofs**: computed from the log's tiles, as defined in
  [c2sp.org/tlog-tiles](https://c2sp.org/tlog-tiles@v1.0.0).

To compute the leaf hash, the client:

1. Decodes the `extra` line, which MUST be exactly 2,420 bytes, to the
   signature.
2. Computes E and `prefix` for each supported submitter key with scheme
   `idleaf-draft-ml-dsa-44`, and finds the key for which the signature verifies
   over `"c2sp.org/idleaf-tlog" || 0x00 || prefix`. If there is none, the check
   fails.
3. Computes the leaf as `prefix || SHA-256(signature)`.
4. Computes the leaf hash as `SHA-256(0x00 || leaf)`.

## Monitoring

These rules apply to anyone who monitors a repository's logs. The repository
SHOULD be one of them.

### Scope

A monitor MUST follow the repository's root history (`N.root.json`) from a
trusted root that is not newer than the first logging root, and MUST accept each
version only as a client would (steps
[5.3.4](https://theupdateframework.github.io/specification/v1.0.37/#update-root),
5.3.5 and [the new step after 5.3.5](#update-the-root-role-53)). Its scope is
every logging root, because a client that holds an older root accepts entries
under that root's keys. In this section, "listed" means listed in any logging
root.

A monitor MUST:

* read every listed log of a kind it supports;
* select entries for every listed submitter key;
* fetch the witness checkpoint of every witness that has a monitoring URL and is
  listed for such a log.

A monitor identifies a log by its origin, a witness by its name within that
log's origin, and entries as the log's kind defines. It MUST take a witness's
monitoring URL and keys from the newest logging root that lists the witness for
that log, because an attacker who holds a retired witness key could otherwise
forge a witness checkpoint that omits a branch that the witness co-signed under
its current keys.

When a logging root lists a log that the monitor is not following, the monitor
MUST read that log from the first entry that it has not checked. When a logging
root lists a submitter key that the monitor is not following, the monitor MUST
check every listed log for earlier entries under that key, because the
repository may log before it publishes a root, and an attacker may submit to a
log that a later logging root lists.

A monitor MUST report to the repository each listed log whose kind it does not
support, each listed log or witness without a supported key, each listed log or
witness key whose signature type it supports but that is not a supported key,
and each listed submitter key that is not a supported key. For entries under
such a submitter key, it skips step 1 of the entry checks. A monitor MAY stop
following a submitter key, log or witness once every logging root that lists it
has expired, and:

* for a submitter key, the monitor has checked the entries under it up to then;
* for a witness of a log, the newest logging root that lists it for that log
  does not give a monitoring URL, or the monitor has since then either fetched a
  witness checkpoint and completed the [witness checks](#witness-checks) on it,
  or failed to fetch one;
* for a log, the monitor has checked its entries up to then and can stop
  following each of its witnesses.

Monitors SHOULD support every signature type that this TAP uses. Rules that
refer to what the latest root lists apply only while the latest root is a
logging root.

### Entry checks

For each selected entry, a monitor MUST:

1. verify the submitter signature, taken from the entry, or from the signature
   file for `idleaf-draft`;
2. compute the entry ID, fetch `tlog/HEX(ID).tlog-statement`, and check that the
   statement is well formed and that its entry digest matches the entry;
3. check that each path and version has at most one digest among the statements
   under submitter keys that one logging root lists together.

An entry whose signature does not verify or cannot be obtained, an entry without
a published statement, a statement that does not match its entry, or two
statements that break step 3 are evidence of a split view, a compromised
submitter key or a misbehaving log. A monitor MUST report them to the
repository. A missing statement or signature is not evidence once every logging
root that lists the entry's submitter key has expired. Step 3 compares
statements instead of leaf bytes, because anyone can resubmit some signatures,
such as ECDSA signatures, in another valid form, and the repository may itself
log a statement again or in another log.

A monitor SHOULD allow a short delay, such as an hour, before it reports an
entry without a published statement, because a CDN or mirror may serve a new
statement some time after the log includes the entry.

Where the repository publishes copies of snapshot metadata, a monitor SHOULD
also check that some logged snapshot lists the path and version of each
statement other than those for snapshot. It reads each logged snapshot from its
copy, after checking that the SHA-256 hash of the copy is the digest in its
statement. It SHOULD run this check for an entry only after a delay, such as a
day, because the repository logs each file before the snapshot that lists it. A
monitor SHOULD report a failure of this check to the repository for explanation,
because it also happens when a logged file's snapshot was held back and never
published.

The repository SHOULD also check each selected entry against its own record of
the statements it submitted. It SHOULD keep that record outside the environment
that holds its online keys, so that an attacker with those keys cannot change
it. An entry that the repository did not submit means that a submitter key is
compromised or the record is incomplete, and the metadata it covers may have
reached some clients. The repository SHOULD then replace the submitter,
snapshot, timestamp and online targets keys, in root and in the delegating
targets metadata, as for any compromise of online keys. That also triggers
fast-forward attack recovery on clients ([step
5.3.11](https://theupdateframework.github.io/specification/v1.0.37/#update-root)).

### Witness checks

A monitor that reads only the log cannot see a hidden branch. For each log it
reads, a monitor:

* MUST rely only on log checkpoints that satisfy the configuration of some
  logging root;
* MUST check that each witness checkpoint it fetches is consistent with the
  checkpoints the log has published, carries a valid signature from at least one
  supported key that some logging root lists for the log, and is co-signed by
  the witness under the hybrid rule;
* MUST recompute the leaf hashes of the entries the log serves, and check that
  they reproduce the root hash of each checkpoint it relies on;
* MUST treat each of the following as evidence of a forked log, or of a
  compromised log key, and report it to the repository:
  * a witness checkpoint that is inconsistent with the log;
  * a log or witness checkpoint whose tree size the log still does not serve in
    full an hour after the monitor first sees that checkpoint;
  * served entries that do not reproduce a checkpoint's root hash;
* MUST report a stall to the repository if the latest root lists the log with a
  threshold greater than 0, and the log has not published a checkpoint that
  satisfies that root's keys, witnesses and threshold for the log, counting only
  witness co-signatures timestamped within a staleness period, such as 12 hours,
  before the check;
* SHOULD report to the repository each witness that the latest root lists for
  the log without a monitoring URL, because its checkpoints cannot be checked;
* MUST report to the repository each witness that the latest root lists for the
  log with a monitoring URL, if the monitor cannot obtain from that URL a
  witness checkpoint that passes the checks above and is not stale, because a
  cache or network attacker can withhold the witness's latest checkpoint, or
  serve an old one from before the witness co-signed a hidden branch.

One log signature is enough on a witness checkpoint, because a witness includes
the log signatures it verified and may know only some of the log's keys. A
witness checkpoint may be up to an hour ahead of the log, because logs collect
co-signatures before they publish a checkpoint.

A witness checkpoint is stale if any co-signature on it from that witness is
older than the time of the check by more than the staleness period. The monitor
sets that period, which MUST be longer than an hour, because a witness may serve
a checkpoint up to an hour older than its latest co-signature, as
[c2sp.org/tlog-witness](https://c2sp.org/tlog-witness@v1.1.0) permits. Monitors
SHOULD allow for clock skew when they compare co-signature timestamps with their
clock. Monitors SHOULD keep the staleness period, the intervals between reads of
each log and between reads of each witness checkpoint, and the delay before
reporting a missing statement short enough that, with the hour a log has to
serve a checkpoint's entries and the hour a witness may delay its checkpoint,
they total less than a day. This is because repositories keep statements, and
monitors keep checking, until 30 days after a root's expiry time, and the
Security Analysis covers clients that verify proofs up to 29 days after their
trusted root's expiry time (see [First install and older
roots](#first-install-and-older-roots)).

# Security Analysis

Consider a client that accepts a metadata file after verifying its proof under a
logging root, called the client's root. Suppose that every log that the client's
root lists and whose kind the client supports has a threshold t greater than 0,
that fewer than t of each log's witnesses collude with whoever holds that log's
key, that the honest witnesses publish at their monitoring URLs the checkpoints
they co-sign, and that monitors obtain ones that are not stale. Then the
accepted file is in one of two places:

* An entry that monitors can read and attribute to one of the repository's
  submitter keys. If the repository publishes a statement for the entry, it
  names the file's path and version.
* A hidden branch of a log. Monitors that read witness checkpoints detect it as
  a forked log, a compromised log key or a stall, but cannot tell which metadata
  was served.

This TAP calls this guarantee the detection property. The majority threshold
gives a second protection, the stall protection, which does not depend on
witnesses publishing their checkpoints:

```mermaid
flowchart TD
    A["A log key holder hides a branch from monitors"] --> B{"At least t witnesses co-signed the branch?"}
    B -- "no" --> C["Clients reject proofs from the branch"]
    B -- "yes" --> D{"Fewer than t witnesses collude, counting those that fail the conditions below?"}
    D -- "yes" --> E["Detection property: an honest witness that co-signed the branch and meets those conditions publishes a checkpoint that shows the branch to monitors"]
    D -- "no" --> F["No detection property"]
    B -- "yes" --> G{"Fewer than 2t-n colluding witnesses, and the stall conditions below hold?"}
    G -- "yes" --> H["Stall protection: any t witnesses include one that refuses checkpoints omitting the branch, so monitors see a stall or unserved entries"]
    G -- "no" --> I["No stall protection"]
```

Monitors check for stalls only against the latest root, and only while it is a
logging root. The stall protection therefore covers only clients whose root
lists a subset of the latest root's logs, with the same witness keys and
thresholds. The stall protection depends on the repository confirming the cause
of each stall without relying on the log's operator, because the holder of a log
key can present an attack as a log that has stopped accepting entries, and an
attack can also look like a witness outage.

Monitors report missing or stale witness checkpoints only while the latest root
is a logging root, and only for the witnesses it lists for each log, at the URLs
and under the keys it gives them. For the detection property, a witness of a log
therefore also counts as colluding unless the latest root is a logging root that
lists it for that log with a monitoring URL and the same set of keys as the
client's root lists for it. It also counts as colluding if the monitor described
below does not support any of those keys.

The stall protection's conditions on the latest root have to hold from when the
client verifies the proof until monitors check for a stall at least a staleness
period later. A witness's conditions on the latest root have to hold from when
the client verifies the proof until monitors fetch its checkpoint at least a
staleness period later.

Both protections also depend on a monitor that reads every root version and
that, for every log that the client's root lists and whose kind the client
supports, reads the log and supports at least one of its keys. They also depend
on the client verifying the proof at most 29 days after the expiry time of the
client's root (see [First install and older
roots](#first-install-and-older-roots)).

| Witness threshold | Detection property holds with up to | Stall protection holds with up to |
|---|---|---|
| 0 | Does not hold, because the holder of the log key alone can fork the log | Does not hold |
| 2 of 3 | 1 colluding witness | 0 colluding witnesses |
| 3 of 4 | 2 colluding witnesses | 1 colluding witness |
| 4 of 5 | 3 colluding witnesses | 2 colluding witnesses |

## Key compromise

| Attacker holds | Effect | Detection |
|---|---|---|
| Online role keys (timestamp, snapshot, online targets) | Clients reject rogue metadata other than timestamp, because the attacker cannot log it. The attacker can deny updates, and serve a logged snapshot that the repository held back. | None needed for rogue metadata that clients reject. Freezes are not detected. |
| Online role keys and a submitter key | Rogue metadata is logged and served to chosen clients. | An entry without a published statement, or a second statement with a different digest for one path and version, except as described below the table. |
| A submitter key only | Entries that do not match any published metadata. Clients never use them. | Monitors report a compromised submitter key. |
| A log key, with fewer than `2t-n` colluding witnesses | No fork with both branches co-signed. With online role keys and a submitter key, an entry that the log does not serve, added to the co-signed tree. Alone, denial of updates. | Witness checkpoints, or, for clients that the stall protection covers, the stall that follows. |
| A log key and at least `2t-n`, but fewer than t, colluding witnesses | A fork with both branches co-signed. With online role keys and a submitter key, rogue metadata accepted on the hidden branch. | Checkpoints that honest witnesses on that branch publish. |
| A log key and at least t colluding witnesses | A fork. With online role keys and a submitter key, rogue metadata accepted. | None |
| Witness keys, or control of witnesses | Forged co-signatures are of use only with the log key. Controlled witnesses can withhold co-signatures and delay new snapshots. | Not needed |
| Root keys | Any change to the configuration, including turning it off, as with any other root setting today. | None, because root is not logged (see [Choice of logged metadata](#choice-of-logged-metadata)) |

Submitter keys sign automatically, like the other online keys, so the second row
is the case to plan for. An attacker in that row who can also write to `tlog/`,
or control a cache or mirror that monitors read it from, can serve monitors a
statement for each rogue entry. Such a statement passes the monitors' duplicate
check if the repository never uses its path and version, or if its submitter key
never shares a root with the key that logged the honest file, as after a root
that replaces every submitter key. Only the repository's own record of submitted
statements reveals such entries.

## Mixed key types

Log, witness and submitter keys can be of mixed types, for example during a
migration. The protections then depend on the types that an attacker can forge:

* **Weakest key.** Under the hybrid rule, the attacker has to forge every type
  that a client supports for a log or witness, so a client, log or witness with
  only an older type is protected only by that type. One submitter signature is
  enough for an entry, so the weakest listed submitter type sets the cost of a
  rogue entry, which is still public and attributed to the repository.
* **Partial checking.** A monitor that checks only an older type accepts witness
  checkpoints forged under it, so it can be shown a checkpoint that omits a
  hidden branch, and kept from reporting a stall.
* **Witnesses without a stronger key.** If the attacker can forge or obtain a
  log's signature, let k be the number of its witnesses that collude with the
  attacker or do not have a key that is of a type the attacker cannot forge and
  is a supported key for both the client and the monitor that [Security
  Analysis](#security-analysis) describes. The detection property then holds
  while k is less than t, and the stall protection while k is less than `2t-n`.
* **Root.** Whoever can forge root can change the configuration, so these
  protections also need a root threshold that the attacker cannot meet with
  forged signatures, in every root that the client or a monitor trusts while the
  attacker can forge signatures.

## Freeze, rollback and fast-forward attacks

Proofs do not affect freshness, which still comes from timestamp expiry.
Withholding proof files denies updates, as withholding any metadata does today.
A holder of the timestamp key can keep chosen clients on an old, logged snapshot
until it expires, because timestamp is not logged. This TAP does not detect
that. The same attacker can serve any logged snapshot, including one that the
repository held back, because anyone can build its proof from public log data
and the copy under `tlog/`. Monitors still see its entry and statement.

The rollback checks are unchanged, and [step
5.3.11](https://theupdateframework.github.io/specification/v1.0.37/#update-root)
still deletes the trusted timestamp and snapshot metadata after a key rotation.
[Step
5.4.5](https://theupdateframework.github.io/specification/v1.0.37/#update-timestamp)
persists timestamp before snapshot is verified, so a holder of the timestamp key
can point timestamp at a snapshot that is not logged and stop clients updating
until the key is replaced, as a fast-forward attack already can.

## First install and older roots

An attacker who controls the repository can withhold the root that enables
logging, or any newer root, until the client's trusted root passes its expiry
time, which is the existing limit on withholding root. A client installed with a
logging root does not need any history from the log, because co-signed
checkpoints are checked without earlier state. A client can verify a proof after
its trusted root's expiry time if its clock is slow, or if its update runs long
after its fixed update start time. If it does so more than 29 days after that
expiry time, it can accept entries that monitors never check, or whose
statements are gone.

## Availability

While every listed log is unavailable, the repository cannot publish new
snapshots. Clients keep updating only until the last logged snapshot, or another
file they need, expires, because a new expiry needs a new version and so a new
entry. With the one-day expiry of [PEP 458](https://peps.python.org/pep-0458/),
that is within a day.

## Privacy

Logs record entry digests or hashes of them, and submitter keys or their hashes.
The entries show when, and how often, a repository publishes, which may matter
for a private repository. Statements, which name paths and versions, are under
`tlog/` and readable by anyone who can read the metadata.

# Backwards Compatibility

| Client | Repository | Result |
|---|---|---|
| Supports this TAP | Does not enable logging | Compatible. The client behaves as today. |
| Supports this TAP | Enables logging | Compatible. The client verifies proofs. |
| Does not support this TAP | Enables logging | Compatible. The client preserves `transparency_log`, as [section 4](https://theupdateframework.github.io/specification/v1.0.37/#document-formats) requires for undefined fields, does not act on it, and is not protected by the log. |
| Does not support this TAP | Does not enable logging | Compatible. |

This TAP needs only a minor version increase of the specification. A repository
that wants older clients to stop updating, instead of ignoring the field, needs
a backwards-incompatible change, for which section 4 suggests a new filename.

# Augmented Reference Implementation

There is no implementation yet. [TAP 1](tap1.md) requires a prototype before
this TAP can be Accepted. The planned prototype covers:

* proof verification in the python-tuf client (ngclient), including ML-DSA-44
  co-signatures through pyca/cryptography 48 or later;
* logging and proof publication in python-tuf's repository tooling, using the
  existing Rekor v2 and Sigsum clients for submission;
* the `idleaf-draft` kind against Sigstore's post-quantum Rekor instance;
* a monitor that checks a repository's entries and the witness checkpoints;
* tests in tuf-conformance.

# References

* [TUF specification 1.0.37](https://theupdateframework.github.io/specification/v1.0.37/)
* [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
* [RFC 6962: Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962)
* [RFC 8785: JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785)
* [RFC 9162: Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162)
* [RFC 9881: ML-DSA in the X.509 Public Key Infrastructure](https://www.rfc-editor.org/rfc/rfc9881)
* [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
* [c2sp.org/signed-note v1.1.0](https://c2sp.org/signed-note@v1.1.0)
* [c2sp.org/tlog-checkpoint v1.1.0](https://c2sp.org/tlog-checkpoint@v1.1.0)
* [c2sp.org/tlog-cosignature v1.1.0](https://c2sp.org/tlog-cosignature@v1.1.0)
* [c2sp.org/tlog-witness v1.1.0](https://c2sp.org/tlog-witness@v1.1.0)
* [c2sp.org/tlog-tiles v1.0.0](https://c2sp.org/tlog-tiles@v1.0.0)
* [c2sp.org/tlog-proof at commit 09f3e51](https://github.com/C2SP/C2SP/blob/09f3e519fe79bcbdccadcf821182e3b488a14d71/tlog-proof.md)
* [c2sp.org/tlog-policy (editor's copy)](https://c2sp.org/tlog-policy)
* [C2SP#244: Identity-based transparency log spec (idleaf-tlog)](https://github.com/C2SP/C2SP/pull/244)
* [Rekor v2 (sigstore/rekor-tiles)](https://github.com/sigstore/rekor-tiles)
* [Sigsum log protocol v1](https://git.glasklar.is/sigsum/project/documentation/-/blob/log.md-release-v1.0.0/log.md)
* [PEP 458](https://peps.python.org/pep-0458/)
* [Mercury: Bandwidth-Effective Prevention of Rollback Attacks Against Community Repositories](https://theupdateframework.io/papers/prevention-rollback-attacks-atc2017.pdf)

[^taps134]: [theupdateframework/taps#134](https://github.com/theupdateframework/taps/issues/134), "Discussion of TAP 16: Snapshot Merkle trees".
[^taps157]: [theupdateframework/taps#157](https://github.com/theupdateframework/taps/pull/157), "Add TAP enabling a verifiable chain of TUF metadata versions" (closed without merging).
[^python-tuf340]: [theupdateframework/python-tuf#340](https://github.com/theupdateframework/python-tuf/issues/340), "Public Log Proposal" (closed).

# Copyright

This document has been placed in the public domain.
