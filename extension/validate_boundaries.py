"""Run Ed25519 boundary and audit-binding checks against the paper artifact."""
import argparse
import copy
import csv
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ledger" / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from xxx_core import b64, canon, new_txn, signed_event
from xxxii_core import FenceGroup
from xxxiii_ledger import EvidenceSink, LocalLedger, RECEIPT_DOMAIN, from_group, verify_evidence
from reference.xxxiii_ledger_original import verify_evidence as verify_original_evidence


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def all_prepared(group, event, txid):
    qc, _ = group.prepare_round(event, txid, stop_at_q=False)
    require(qc is not None and group.check_prepare_qc(qc, txid), "invalid PREPARE QC")
    return qc


def signed_grid(f):
    """One concrete signer assignment for each feasible set-cardinality profile."""
    u, b = [Ed25519PrivateKey.generate() for _ in range(2)]
    group = FenceGroup(f, u.public_key(), b.public_key())
    n, q = group.policy.n, group.policy.q
    rows = []
    try:
        for k in range(n + 1):
            final_signers = set(range(k))
            for overlap in range(k + 1):
                for offline_only in range(n - k + 1):
                    offline = set(range(overlap)) | set(range(k, k + offline_only))
                    txid = f"grid-{f}-{k}-{overlap}-{offline_only}"
                    tx = new_txn(txid, "A", "P", 100)
                    group.register_transaction(tx)
                    execute = signed_event("COMMIT", tx, u, bank_key=b)
                    revoke = signed_event("REVOKE", tx, u)
                    qc = all_prepared(group, execute, txid)
                    for i in sorted(final_signers):
                        require(group.nodes[i].final(execute, txid, qc) is not None, txid)
                    fence, attempted = group.fence_round(revoke, txid, offline=offline)
                    eligible = n - len(final_signers | offline)
                    predicted = eligible >= q
                    observed = group.check_fence(fence, txid)
                    require(observed == predicted, txid)
                    rows.append(dict(f=f, n=n, q=q, prior_final=k, offline=len(offline),
                                     overlap=overlap, unavailable=k+offline_only,
                                     eligible=eligible, predicted=int(predicted),
                                     observed=int(observed), attempted=attempted))
    finally:
        group.close()
    return rows


def terminal_schedule(f, directory):
    """Recover from PREPARE-only and retain a terminal split across restart."""
    u, b = [Ed25519PrivateKey.generate() for _ in range(2)]
    group = FenceGroup(f, u.public_key(), b.public_key(), db_dir=directory)
    q = group.policy.q
    try:
        tx = new_txn(f"prepare-only-{f}", "A", "P", 100)
        group.register_transaction(tx)
        execute = signed_event("COMMIT", tx, u, bank_key=b)
        revoke = signed_event("REVOKE", tx, u)
        qc = all_prepared(group, execute, tx["txn_id"])
        fence, _ = group.fence_round(revoke, tx["txn_id"])
        require(group.check_fence(fence, tx["txn_id"]), "PREPARE blocked FENCE")
        require(group.check_prepare_qc(qc, tx["txn_id"]), "PREPARE QC was lost")
        final, _ = group.final_round(execute, tx["txn_id"], qc)
        require(final is None, "stale PREPARE QC permitted FINAL quorum")

        tx = new_txn(f"terminal-split-{f}", "A", "P", 100)
        txid = tx["txn_id"]
        group.register_transaction(tx)
        execute = signed_event("COMMIT", tx, u, bank_key=b)
        revoke = signed_event("REVOKE", tx, u)
        qc = all_prepared(group, execute, txid)
        for i in range(f+1):
            require(group.nodes[i].final(execute, txid, qc) is not None, "FINAL seed failed")
        for i in range(f+1, 2*(f+1)):
            require(group.nodes[i].fence(revoke, txid) is not None, "FENCE seed failed")
        keys = group.keys
    finally:
        group.close()

    group = FenceGroup(f, u.public_key(), b.public_key(), keys=keys, db_dir=directory)
    try:
        group.register_transaction(tx)
        final, _ = group.final_round(execute, txid, qc)
        fence, _ = group.fence_round(revoke, txid)
        require(final is None and fence is None, "restart or retry broke the split")
        return dict(f=f, q=q, online=group.policy.n, initial_final=f+1, initial_fence=f+1,
                    final_after_restart=0, fence_after_restart=0,
                    prior_prepare_qc_valid=True, stale_prepare_qc_blocked=True)
    finally:
        group.close()


def audit_regression(f, directory):
    u, b, l = [Ed25519PrivateKey.generate() for _ in range(3)]
    group = FenceGroup(f, u.public_key(), b.public_key())
    verifier = from_group(group)
    cases = []
    try:
        for kind in ("COMMIT", "REVOKE"):
            tx = new_txn(f"audit-{f}-{kind}", "A", "P", 100)
            txid = tx["txn_id"]
            group.register_transaction(tx)
            if kind == "COMMIT":
                event = signed_event(kind, tx, u, bank_key=b)
                qc = all_prepared(group, event, txid)
                cert, _ = group.final_round(event, txid, qc)
            else:
                event = signed_event(kind, tx, u)
                cert, _ = group.fence_round(event, txid)
            ledger = LocalLedger(directory / f"{kind}-ledger.sqlite", verifier, l)
            sink = EvidenceSink(directory / f"{kind}-sink.sqlite", verifier, l.public_key())
            try:
                ledger.register(tx)
                require(ledger.apply(cert, kind) in ("COMMITTED", "REVOKED"), "ledger rejection")
                clean = ledger.get_evidence(txid)
                require(sink.deliver(clean) == "DELIVERED", "valid package rejected")
                changed = copy.deepcopy(clean)
                changed["txid"] = changed["receipt"]["body"]["txid"] = f"wrong-{txid}"
                body = changed["receipt"]["body"]
                signature = l.sign(RECEIPT_DOMAIN + canon(body))
                changed["receipt"]["signature"] = b64(signature)
                l.public_key().verify(signature, RECEIPT_DOMAIN + canon(body))
                require(changed["certificate"] == clean["certificate"], "certificate changed")
                require(verifier.verify(changed["certificate"], kind, tx), "certificate invalid")
                old_accepts = verify_original_evidence(changed, verifier, l.public_key())
                require(old_accepts, "historical negative control did not reproduce")
                require(not verify_evidence(changed, verifier, l.public_key()), "alias accepted")
                require(sink.deliver(changed) == "INVALID" and sink.count() == 1, "sink accepted alias")
                cases.append(dict(f=f, kind=kind, clean_accepted=True,
                                  historical_re_signed_alias_accepted=old_accepts,
                                  re_signed_alias_accepted=False))
            finally:
                sink.close()
                ledger.close()
    finally:
        group.close()
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "reproduced" / "extension")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    grid, terminal, audit = [], [], []
    for f in (1, 2):
        grid.extend(signed_grid(f))
        with tempfile.TemporaryDirectory() as tmp:
            terminal.append(terminal_schedule(f, Path(tmp) / "witness"))
            audit.extend(audit_regression(f, Path(tmp)))
    with (args.out / "availability_grid.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(grid[0]))
        writer.writeheader()
        writer.writerows(grid)
    summary = {"profiles": len(grid), "by_f": {},
               "prepared_and_terminal_controls": terminal, "audit_regression": audit}
    for f in (1, 2):
        subset = [r for r in grid if r["f"] == f]
        summary["by_f"][f] = dict(profiles=len(subset), accepted=sum(r["observed"] for r in subset),
                                  disagreements=sum(r["predicted"] != r["observed"] for r in subset))
    output = json.dumps(summary, indent=2) + "\n"
    (args.out / "summary.json").write_text(output, encoding="utf-8")
    print(output, end="")


if __name__ == "__main__":
    main()
