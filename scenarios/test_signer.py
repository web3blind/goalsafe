"""Offline-only tests: fresh synthetic secp256k1 keys, never wallet files."""

import json
import os
import subprocess
import unittest
from contextlib import contextmanager
from copy import deepcopy
from typing import Any


class SignerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = r"""
const c = require('node:crypto');
const {createRequire} = require('node:module');
const r = createRequire(require('node:path').resolve('package.json'));
const {computeAddress, Interface} = r('ethers');
const pass = c.randomBytes(24).toString('hex');
const {privateKey, publicKey} = c.generateKeyPairSync('ec', {namedCurve:'secp256k1'});
const pub = publicKey.export({format:'jwk'});
const b = x => Buffer.from(x,'base64url').toString('hex');
console.log(JSON.stringify({pass, pem:privateKey.export({type:'pkcs8',format:'pem',cipher:'aes-256-cbc',passphrase:pass}), address:computeAddress('0x04'+b(pub.x)+b(pub.y)), claim:new Interface(['function claimFees(bytes32)']).encodeFunctionData('claimFees',['0x'+'11'.repeat(32)])}));
"""
        cls.fixture = json.loads(
            subprocess.check_output(["node", "-e", fixture], text=True)
        )

    def tx(self) -> dict[str, Any]:
        return {
            "type": 2,
            "chainId": 8453,
            "nonce": 0,
            "gasLimit": 200000,
            "maxFeePerGas": 1000000000,
            "maxPriorityFeePerGas": 1000000,
            "to": "0x" + "22" * 20,
            "value": 0,
            "data": self.fixture["claim"],
            "accessList": [],
        }

    def policy(self, tx=None, operation="claimFees"):
        return {
            "approved_transaction": deepcopy(tx or self.tx()),
            "expected_sender": self.fixture["address"],
            "manager": "0x" + "22" * 20,
            "operation": operation,
        }

    @contextmanager
    def fds(self, pem=None, password=None):
        pairs = [os.pipe(), os.pipe()]
        try:
            for (_, w), data in zip(
                pairs, [pem or self.fixture["pem"], password or self.fixture["pass"]]
            ):
                os.write(w, data.encode())
                os.close(w)
            yield pairs[0][0], pairs[1][0]
        finally:
            for r, _ in pairs:
                os.close(r)

    def sign(self, tx=None, **changes):
        import signer

        transaction = tx or self.tx()
        policy = self.policy(transaction)
        policy.update(changes)
        with self.fds() as (k, p):
            return signer.sign_transaction(
                transaction, key_fd=k, passphrase_fd=p, **policy
            )

    def encode(self, operation, args):
        if operation == "recenter":
            args = [[args[0], *args[1]]]
        signatures = {
            "allocate": "function allocate((bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128)[])",
            "recenter": "function recenter((bytes32,int24,int24,bool,uint256,uint160,uint256,uint128))",
        }
        code = "const {createRequire}=require('node:module'); const r=createRequire(require('node:path').resolve('package.json')); const {Interface}=r('ethers'); const p=JSON.parse(process.argv[1]); console.log(new Interface([p.signature]).encodeFunctionData(p.operation,p.args));"
        return subprocess.check_output(
            [
                "node",
                "-e",
                code,
                json.dumps(
                    {
                        "signature": signatures[operation],
                        "operation": operation,
                        "args": args,
                    }
                ),
            ],
            text=True,
        ).strip()

















if __name__ == "__main__":
    unittest.main()
