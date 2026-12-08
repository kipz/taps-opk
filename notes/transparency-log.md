# Transparency log TAP: working notes

These are working notes for a new TUF Augmentation Proposal (TAP) that adds a transparency log of snapshot metadata to TUF. They are not the TAP.

The main reason for the TAP is that [TAP 16](../tap16.md) (snapshot Merkle trees) relies on third-party auditors but gives a client no way to know that an auditor checked the same tree the client received. Justin Cappos put [taps#188](https://github.com/theupdateframework/taps/pull/188) (Accept TAP 16) on hold on 9 May 2026 for this reason:

> Let's make sure the feature add into python-tuf can land first. I do think we'll do something transparency log related / adjacent as a TAP before we merge this. Then this can use that as a building block.

As of 8 December 2026 there is no issue or PR for that TAP in any theupdateframework repository. Justin and NYU are not writing one.

## Decisions

| Question | Decision |
|---|---|
| Problem | Split views (equivocation) by an attacker who holds online keys. Clients enforce log inclusion. An audit trail of snapshots follows from that. |
| What is logged | Snapshot metadata only. Under TAP 16, the `merkle_root` stands in for snapshot. Timestamp is not logged. |
| Root | Not logged for now. The options are kept in Rationale (see [Root logging](#root-logging)). |
| Log operator | Any log that meets the spec. The TAP suggests Sigstore's public Rekor instance. |
| Witnesses and auditors | The log and its witnesses are generic and know nothing about TUF. TAP 16 auditors act as monitors that read the same log. Whether clients require auditor sign-off stays in TAP 16. |
| Log outage | The repository does not publish a new snapshot until it is logged. Root lists more than one log. Clients get no grace period for unlogged snapshots. |
| First adopter | Not decided. |

## Terminology

The TAP needs a terminology section, because CT, TAP 16 and TAP 18 use these words differently.

* **Split view (equivocation):** different clients are shown different, validly signed metadata for the same version. Also called a fork attack.
* **Checkpoint:** a signed statement of the log's size and root hash. CT calls it a signed tree head. The TAP should use the [C2SP tlog-checkpoint](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md) term.
* **Witness:** checks that each new checkpoint is consistent with the last one it saw, and co-signs it. It does not read entries.
* **Monitor:** reads log entries and checks them against TUF rules. It reports problems after the fact.
* **TAP 16 auditor:** a monitor that runs the TAP 16 checks on each tree and may sign its result.
* **Inclusion proof** and **consistency proof** as in [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962).

## Motivation

* **Split view without TAP 16.** An attacker with the online snapshot key, and with an online targets key in PEP 458-style bin delegations, can sign a snapshot that points to a malicious package and serve it to one client. Everyone else, including the repository's own monitoring, sees the honest snapshot, and nothing records that the second one exists. If clients only accept snapshots with an inclusion proof against a witnessed checkpoint, the attacker has to log the malicious snapshot, and the repository can see it.
* **TAP 16.** Its auditors check the tree they are shown. The log makes them check the tree clients are shown. This replaces the three auditor mechanisms in TAP 16, which jku described as impractical or undefined ([taps#134](https://github.com/theupdateframework/taps/issues/134)).
* The TAP has to be useful without TAP 16. TAP 16 is one consumer.
* The TAP gives detection and attribution. It does not stop an attacker with keys from signing a malicious snapshot, but it makes the snapshot public.

## Rationale

### Existing mechanisms

The editors will ask why each of these is not enough. The draft needs a paragraph for each.

* **TAP 16 auditor signatures on timestamp** ([tap16.md:190-194](../tap16.md)). These are close to witness co-signing, but jku called the mechanism impractical. Auditor keys in root also tie every repository to specific auditors.
* **TAP 4 multi-repository consensus.** It requires a threshold of repositories to agree on targets. It only helps when there are independent repositories, and most deployments have one.
* **TAP 3 multi-role delegation.** This is how TAP 18 requires auditor signatures. It applies to targets roles only, never to snapshot.
* **Mirrors.** They serve the same signed metadata, so they cannot detect a split view.
* **Archiving every metadata version.** jku suggested this on [taps#157](https://github.com/theupdateframework/taps/pull/157). An archive held by the repository can itself be shown differently to different readers. A witnessed log cannot.
* **Root chaining.** Clients get the history of root ([python-tuf#340](https://github.com/theupdateframework/python-tuf/issues/340) was closed in its favour), but no history of snapshot.

### Prior discussion

| Where | When | What was said |
|---|---|---|
| [python-tuf#340](https://github.com/theupdateframework/python-tuf/issues/340) (issue) | 2016 to 2018 | ecordell proposed a tamper-evident public log of root changes, from Notary work. Closed after root chaining (`N.root.json`) was adopted. |
| [taps#125](https://github.com/theupdateframework/taps/pull/125) (PR) | 2020 to 2021 | joshuagl asked for a proof-of-concept auditor, and recommendations for integrating auditors into the client, before TAP 16 leaves Draft. He also asked what happens when an auditor starts watching a repository late. |
| [taps#134](https://github.com/theupdateframework/taps/issues/134) (issue) | 2021 to 2025 | TAP 16 discussion. jku said the requirement that clients check auditors cannot be enforced, and that the mechanisms are impractical or undefined. jku and trishankatdatadog said root should declare which features a repository uses, so an attacker with online keys cannot switch a client into a mode with a known bug. In 2025 jku said a Merkle prefix tree would make the repository an online service instead of static files. |
| [taps#153](https://github.com/theupdateframework/taps/issues/153) (issue) | 2022, no replies | doanac needs a tamper-resistant audit log of root changes. Out of scope while root is not logged. |
| [taps#157](https://github.com/theupdateframework/taps/pull/157) (PR, withdrawn) | 2022 to 2023 | adityasaky proposed hash-chaining snapshot versions. trishankatdatadog said it only detects fork attacks together with an append-only log or gossip. jku asked why archiving every metadata version is not enough, and said a transparency log is more useful if you need to know when things were made available. lukpueh asked whether strictly increasing timestamps already provide the chain. |
| [TAP 18](../tap18.md) (Draft) | 2022 onwards | Uses a Certificate Transparency (CT) log for Fulcio certificates and Rekor for signatures. Clients verify offline by default. A central authority verifies online and monitors the log. Auditors sign metadata that clients require through TAP 3. This is the nearest precedent in TUF. Its signed entry timestamp (SET) wording is out of date, because Rekor v2 dropped SETs. |
| [taps#190](https://github.com/theupdateframework/taps/issues/190) and [#189](https://github.com/theupdateframework/taps/pull/189) | 2024 to 2026 | Scale-out discussion for high-volume repositories, which is not the same as the accepted TAP 21 (ML-DSA). The use cases are at Packagist scale, with more than one release per second, so the log has to keep up with the snapshot rate of large repositories. |

### Prior art

* **Certificate Transparency.** RFC 6962 is the deployed version, now mostly served through the [C2SP static-ct-api](https://github.com/C2SP/C2SP/blob/main/static-ct-api.md) (Sunlight, Tessera). RFC 9162 is Experimental and not deployed. Signed certificate timestamps (SCTs) are promises of inclusion, and clients rarely audit them.
* **Go checksum database (sumdb).** A log of module hashes, served as tiles. Clients keep the last checkpoint and check consistency.
* **C2SP:** `signed-note`, `tlog-checkpoint`, `tlog-cosignature`, `tlog-witness`, `tlog-tiles`. Sigsum uses the checkpoint and cosignature formats with its own HTTP API. Rekor v2 serves tiles. I don't know whether Rekor v2 requires witness co-signatures today.
* **Witness networks:** Armored Witness, omniwitness.
* **Key transparency.** CONIKS hash-chains its signed tree roots and relies on gossip. Meta's AKD uses epoch-to-epoch append-only proofs checked by an external auditor. Google's keytransparency put map roots in a Trillian log, but it is archived and Trillian's verifiable map has been removed. Cite the IETF KEYTRANS working group and transparency.dev's "verifiable log-derived map" instead.
* **Binary transparency.** Android Pixel binary transparency is live. Firefox's 2017 proposal did not ship. Contour is an academic design anchored in Bitcoin.

### Root logging

Root is not logged for now. These are the options for later:

| Option | Detects a targeted root compromise | Recovery if every listed log fails |
|---|---|---|
| A. The repository logs root, and clients don't check | No | Unaffected |
| B. Clients require root in any one listed log | Yes | Clients cannot recover without action outside TUF |
| C. As B, but a root signed by a higher threshold of root keys may skip the log | Yes, unless the attacker has that higher threshold | Possible, but adds a second root threshold to the spec |

The difficulty is that root is how everything else, including the log configuration, is replaced. Snapshot logging has root above it as the way to recover. Root has nothing above it. B is reasonable if root always lists at least two logs from independent operators.

## Specification

Items to settle, in rough order:

1. **Opt-in through root.** Root declares the logs, the witness keys and threshold, and the checkpoint origin line for each log. Spec §4 requires implementations to keep unknown fields when hashing and re-serialising, which is what lets older clients ignore the new field. Removing the field needs the root keys, which answers the downgrade concern from taps#134.
2. **Mandatory hashes.** HASHES in timestamp `meta` is OPTIONAL in the spec (§4.4). Without it, timestamp commits only to the snapshot version, and a split view can serve two snapshots with the same version. When root enables the log, timestamp MUST include the snapshot hash. The same applies from snapshot to targets.
3. **Entry contents.** Snapshot's canonical signed bytes, or their hash. Each entry needs a repository identifier, the snapshot version, and the root version in force, so monitors in a shared log can find a repository's entries and handle key rotation. Check how this maps to Rekor v2's `hashedrekord` or `dsse` entry types, and what Rekor does with duplicate entries.
4. **Under TAP 16.** The entry is the `merkle_root`. A log proves everyone saw the same root, but not that the tree is well formed. TAP 16 must require one leaf per role (a map keyed by role name), and treat missing leaves as a failure. This belongs in TAP 16, but the log TAP should say what it needs from TAP 16.
5. **Where proofs and checkpoints are served.** The repository serves them as static files next to snapshot, so clients never contact the log. `timestamp.json` is the only file without consistent-snapshot naming, so proofs and checkpoints need names based on the snapshot version or hash, and a fixed fetch order, to avoid CDN races. The option of wrapping snapshot conflicts with [TAP 17](../tap17.md), which removes the signature wrapper.
6. **Client workflow.** After verifying snapshot, the client verifies the inclusion proof against a checkpoint co-signed by a threshold of the witnesses listed in root. If verification fails, it rejects the snapshot. Freshness still comes from timestamp, which is signed often and not logged.
7. **Client state.** With co-signed checkpoints, a first install or lost local state is safe, because the client does not need history. Storing the last checkpoint and checking consistency is defence in depth.
8. **No promises of inclusion.** Clients require an inclusion proof. Accepting an SCT- or SET-style promise reopens the hole, because an attacker with the log key can issue a promise and never add the entry. Tessera, Sigsum and Rekor v2 add entries within seconds, and snapshot changes less often than timestamp.
9. **Log outage.** The repository does not publish a snapshot until it is logged. Timestamp keeps being re-signed against the last logged snapshot, so clients keep updating. Only new releases wait. Root lists more than one log, and an entry in any one is enough.
10. **Key rotation.** Log keys, witness keys and Rekor shards change more often than root. Root should list the next shard before rollover. Say whether [TAP 8](../tap8.md) applies to log and witness keys. Rotation of timestamp and snapshot keys already resets version history (client workflow step 5.3.11), and TAP 16 copies this. The log must record which root version each entry was made under, so monitors can tell a legitimate reset from a rollback.
11. **Spec versus POUF.** The spec defines what is checked. A POUF (Protocol, Operations, Usage and Format document, [TAP 11](../tap11.md)) defines the encodings, for example by pointing at C2SP. The TAP 16 POUF ([taps#133](https://github.com/theupdateframework/taps/pull/133)) has had no activity since 2021, because it was waiting for an implementation. The draft and the POUF for this TAP should be written together.
12. **Algorithm agility.** C2SP signed notes and co-signatures assume Ed25519. TAP 21 adds ML-DSA. Root needs to name the signature type of each log and witness key.

## Security analysis

* **Key compromise cases.** For each case, what the attacker can do and what is detected:
  * snapshot key only
  * snapshot and timestamp keys
  * snapshot key and log key
  * the log key only
  * witnesses below and above threshold
  * a threshold of witnesses colluding with the log

  TAP 18's security analysis is a template.
* **What witnesses cannot catch.** An attacker with the snapshot key who logs a malicious snapshot produces a consistent log. Only monitors catch this. Monitor rules: at most one entry per repository and snapshot version, versions only go up within a root version, and the repository flags any entry it did not sign.
* **Response.** Say how a detected problem reaches clients. A failed consistency proof is portable evidence of log misbehaviour. Recovery is a root change that rotates the snapshot, log or witness keys.
* **Privacy.** Hashed role names have low entropy and can be brute-forced. Entry timing shows how often a private repository publishes. Offline proofs mean the log never sees which clients fetch what.

## Backwards compatibility

Repositories that do not opt in are unaffected. Older clients ignore the new root field (spec §4) and lose only the detection. Hashes become mandatory in timestamp `meta` only for repositories that opt in.

## Augmented reference implementation

* python-tuf ngclient for verification, and repository-side code on the Metadata API, which jku proposed on [python-tuf#1603](https://github.com/theupdateframework/python-tuf/pull/1603).
* Reuse an existing log (Rekor v2, Tessera or Sigsum) instead of writing one. Include a witness and a monitor.
* Add tuf-conformance tests if possible.
* [TAP 1](../tap1.md) recommends writing the prototype alongside the TAP. One is required before the TAP can be Accepted.

## TAP process

From [TAP 1](../tap1.md) and [TAP 2](../tap2.md):

1. **Champion.** Each TAP needs one, who writes it, runs the discussion and builds consensus.
2. **Check the idea first.** Ask on the TUF [specification issue tracker](https://github.com/theupdateframework/specification/issues), the [#tuf channel](https://cloud-native.slack.com/archives/C8NMD3QJ3) on CNCF Slack, the mailing list, or at a community meeting.
3. **Draft PR.** Open a PR to the taps repository in TAP 2 format. The editors assign the number, mark it Draft and merge it. #189 is open and unnumbered, so I don't know which number this TAP will get. Feedback goes on a discussion issue.
4. **Accepted.** Request acceptance through an issue or PR. A Standardization TAP needs a prototype of the reference implementation (python-tuf).
5. **Final.** The reference implementation is merged and the spec is updated.

Format:

* Required sections: Preamble, Abstract (about 200 words), Motivation, Rationale, Specification, Security Analysis, Backwards Compatibility, Augmented Reference Implementation, Copyright.
* Title of at most 44 characters. TAP 1 says `Created` SHOULD use dd-mmm-yyyy, but recent TAPs don't follow it. Use `Requires:` for dependencies. TAP 16 would later add `Requires:` for this TAP.
* Rationale covers alternatives, related work, evidence of consensus and objections raised.
* Specification must be detailed enough for interoperable implementations.
* RFC 2119 keywords. Public domain or CC BY 4.0.
* One focused idea per TAP.
* This is a Standardization TAP, because it changes the client workflow.

## Open questions

* First adopter. My suggestion is a tuf-on-ci repository modelled on the Sigstore root for the prototype, with Packagist and PyPI named as the scale targets.
* Whether Rekor v2 entry types fit TUF signatures over canonical JSON, whether Rekor accepts ML-DSA, and whether its witnessing is enforced today.
* How detection reaches clients (see Security analysis).
* Whether to combine root's log declaration with jku's feature-declaration idea from taps#134, or keep them separate.
