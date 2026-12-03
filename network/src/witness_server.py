"""One witness as a separate OS process serving length-prefixed JSON over TCP.

The process hosts exactly one witness of variant T (one-phase terminal vote,
xxx_core.Witness), V (xxxi_core.RecoveryWitness) or A (xxxii_core.FenceWitness)
backed by its own file-based SQLite database in WAL mode with synchronous=FULL,
so every terminal vote is fsync'ed before the signature leaves the process.
Keys are derived deterministically from a public label: synthetic test keys only.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'protocol' / 'src'))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from xxx_core import QuorumPolicy, WitnessGroup, Witness  # noqa: E402
from xxxi_core import RecoveryGroup, RecoveryWitness  # noqa: E402
from xxxii_core import FenceGroup, FenceWitness  # noqa: E402


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def keyset(seed, n):
    return key(f'{seed}-user'), key(f'{seed}-bank'), [key(f'{seed}-w{i}') for i in range(n)]


def durable(conn):
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=FULL')


def build(variant, f, wid, seed, db_path):
    n = 3 * f + 1
    user, bank, keys = keyset(seed, n)
    if variant == 'T':
        g = WitnessGroup(QuorumPolicy(f), bank.public_key(), user.public_key(), keys=keys)
        for nd in g.nodes:
            nd.close()
        node = Witness(wid, keys[wid], db_path, user_public=user.public_key(), bank_public=bank.public_key())
        durable(node.conn)
    elif variant == 'V':
        g = RecoveryGroup(f, user.public_key(), bank.public_key(), keys=keys)
        for nd in g.nodes:
            nd.close()
        node = RecoveryWitness(g, wid, keys[wid], str(db_path))
        durable(node.db)
    else:
        g = FenceGroup(f, user.public_key(), bank.public_key(), keys=keys)
        for nd in g.nodes:
            nd.close()
        node = FenceWitness(g, wid, keys[wid], str(db_path))
        durable(node.db)
    g.nodes = [node]
    return g, node, user, bank


class Server:
    def __init__(self, variant, f, wid, seed, db_path):
        self.variant = variant
        self.g, self.node, self.user, self.bank = build(variant, f, wid, seed, db_path)

    def dispatch(self, req):
        op = req['op']
        if op == 'PING':
            return {'ok': True}
        if op == 'REGISTER':
            if self.variant == 'A':
                self.g.register_transaction(req['tx'])
            return {'ok': True}
        if op == 'VOTE':          # T
            sig = self.node.vote(req['event'], self.g.policy_id, self.user.public_key(), self.bank.public_key())
            return {'sig': sig}
        if op == 'PREPARE':
            return {'sig': self.node.prepare(req['event'], req['txid'], req['view'], req.get('vc'))}
        if op == 'FINAL':
            return {'sig': self.node.final(req['event'], req['txid'], req['pqc'])}
        if op == 'FENCE':
            return {'sig': self.node.fence(req['event'], req['txid'])}
        if op == 'NEWVIEW':
            return {'report': self.node.new_view(req['txid'], req['view'])}
        raise ValueError(op)

    async def handle(self, reader, writer):
        try:
            while True:
                hdr = await reader.readexactly(4)
                (ln,) = struct.unpack('>I', hdr)
                body = await reader.readexactly(ln)
                req = json.loads(body)
                try:
                    resp = self.dispatch(req)
                except Exception as exc:          # malformed input is answered, not fatal
                    resp = {'error': type(exc).__name__}
                resp['rid'] = req.get('rid')
                out = json.dumps(resp, separators=(',', ':')).encode()
                writer.write(struct.pack('>I', len(out)) + out)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        finally:
            writer.close()


async def main_async(a):
    srv = Server(a.variant, a.f, a.wid, a.seed, a.db)
    server = await asyncio.start_server(srv.handle, '127.0.0.1', a.port)
    print('READY', flush=True)
    async with server:
        await server.serve_forever()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--variant', choices=('T', 'V', 'A'), required=True)
    ap.add_argument('--f', type=int, required=True)
    ap.add_argument('--wid', type=int, required=True)
    ap.add_argument('--port', type=int, required=True)
    ap.add_argument('--seed', default='net')
    ap.add_argument('--db', type=Path, required=True)
    a = ap.parse_args()
    asyncio.run(main_async(a))


if __name__ == '__main__':
    main()
