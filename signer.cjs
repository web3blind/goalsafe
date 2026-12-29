'use strict';
// Offline child: never load wallet configuration or providers.
const fs = require('node:fs');
const crypto = require('node:crypto');
const trusted = require;
const { Wallet, Interface, Transaction, getAddress, keccak256 } = trusted('ethers');
const { parseTransaction, recoverTransactionAddress } = trusted('viem');

const signatures = {
  allocate: 'function allocate((bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128)[])',
  claimFees: 'function claimFees(bytes32)',
  recenter: 'function recenter((bytes32,int24,int24,bool,uint256,uint160,uint256,uint128))',
};
const fields = ['type','chainId','nonce','gasLimit','maxFeePerGas','maxPriorityFeePerGas','to','value','data','accessList'];
function requireThat(condition) { if (!condition) throw new Error('rejected'); }
function quantity(value, bits) {
  requireThat(typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value) && value.length <= 78);
  const n = BigInt(value);
  requireThat(n < (1n << BigInt(bits)));
  return n;
}
function address(value) {
  requireThat(typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value));
  const a = getAddress(value);
  requireThat(BigInt(a) !== 0n);
  return a.toLowerCase();
}
function range(lower, upper) {
  requireThat(lower >= -887272n && lower < upper && upper <= 887272n);
}
function calldata(data, operation) {
  requireThat(Object.hasOwn(signatures, operation));
  requireThat(typeof data === 'string' && /^0x(?:[0-9a-fA-F]{2})+$/.test(data) && data.length <= 131074);
  const abi = new Interface([signatures[operation]]);
  const args = abi.decodeFunctionData(operation, data);
  requireThat(abi.encodeFunctionData(operation, args).toLowerCase() === data.toLowerCase());
  if (operation === 'recenter') {
    const p = args[0];
    range(p[1], p[2]);
    requireThat(p[4] === 0n && p[5] === 0n && p[6] === 0n && p[7] > 0n);
  } else if (operation === 'allocate') {
    requireThat(args[0].length > 0);
    for (const p of args[0]) { range(p[2], p[3]); requireThat(p[10] > 0n); }
  }
  return data.toLowerCase();
}
function validate(tx, policy) {
  requireThat(tx && Object.keys(tx).sort().join() === [...fields].sort().join());
  requireThat(quantity(tx.type, 8) === 2n && quantity(tx.chainId, 64) === 8453n);
  requireThat(quantity(tx.value, 256) === 0n);
  requireThat(Array.isArray(tx.accessList) && tx.accessList.length === 0);
  requireThat(address(tx.to) === address(policy.manager));
  const gas = quantity(tx.gasLimit, 64);
  const fee = quantity(tx.maxFeePerGas, 256);
  const priority = quantity(tx.maxPriorityFeePerGas, 256);
  requireThat(gas > 0n && fee > 0n && priority <= fee);
  const result = {
    type: 2, chainId: 8453n, nonce: quantity(tx.nonce, 53), gasLimit: gas,
    maxFeePerGas: fee, maxPriorityFeePerGas: priority,
    to: address(tx.to), value: 0n, data: calldata(tx.data, policy.operation), accessList: [],
  };
  address(policy.expected_sender);
  return result;
}
// This ABI is deliberately NOT in signatures: legacy signing cannot select it.
const moveSignature = 'function moveLiquidity(bytes32,uint128,(bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128))';
const moveABI = new Interface([moveSignature]);
const moveSelector = moveABI.getFunction('moveLiquidity').selector;
const inclusionBlocker = 'CAPPED_RECENTER_INCLUSION_ENVELOPE_UNPROVEN';
const implementation = '0x3e861c49e824c06067f9198d8d5f0cb7a2f110d3';
const zero = '0x' + '0'.repeat(40);
const usdc = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const btc = '0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf';
function exact(value, keys) {
  requireThat(value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).sort().join() === [...keys].sort().join());
}
function fixed(value, bytes) {
  requireThat(typeof value === 'string'
    && new RegExp('^0x[0-9a-f]{' + bytes * 2 + '}$').test(value));
  return value;
}
function isMove(tx) {
  return typeof tx?.data === 'string' && tx.data.slice(0, 10).toLowerCase() === moveSelector;
}
function uintWord(n) { return n.toString(16).padStart(64, '0'); }
function inspectMove(policy) {
  exact(policy, ['mode','transaction','approved','expected_sender','manager','operation','intent','snapshot']);
  requireThat(['inspect_move','admit_move','validate_move'].includes(policy.mode) && policy.operation === 'moveLiquidity');
  const i = policy.intent, s = policy.snapshot;
  exact(i, ['manager','operator','implementation','block_number','block_hash','block_timestamp',
    'expires_at','calldata_hash','words','currency0','currency1','fee','tick_spacing','hooks',
    'price0_e18','price1_e18','spendable0','spendable1','sibling_usd_e18',
    'max_gas','max_fee','max_priority','gas_budget_wei']);
  exact(s, ['chain_id','manager','operator','implementation','manager_code','block_number',
    'block_hash','block_timestamp','now','source_salt','source_liquidity','pool_id']);
  requireThat(address(i.manager) === address(policy.manager) && address(s.manager) === address(i.manager));
  requireThat(address(i.operator) === address(policy.expected_sender) && address(s.operator) === address(i.operator));
  requireThat(address(i.implementation) === implementation && address(s.implementation) === implementation);
  requireThat(address(i.manager) !== implementation);
  requireThat(s.manager_code === '0x363d3d373d3d3d363d73' + implementation.slice(2) + '5af43d82803e903d91602b57fd5bf3');
  requireThat(quantity(s.chain_id, 64) === 8453n);
  for (const k of ['block_number','block_timestamp']) {
    requireThat(quantity(i[k], 64) > 0n && i[k] === s[k]);
  }
  requireThat(fixed(i.block_hash, 32) === fixed(s.block_hash, 32) && BigInt(i.block_hash) !== 0n);
  const now = quantity(s.now, 64), timestamp = quantity(s.block_timestamp, 64);
  requireThat(timestamp <= now && now - timestamp <= 120n
    && now < quantity(i.expires_at, 64));
  const a = fixed(i.currency0, 20), b = fixed(i.currency1, 20);
  // Native ETH is zero by the actual v4 PoolKey; no other zero currency is allowed.
  requireThat((a === zero && b === usdc) || (a === usdc && b === btc));
  requireThat(i.hooks === zero);
  const fee = quantity(i.fee, 24), spacing = quantity(i.tick_spacing, 15);
  requireThat(fee <= 1000000n && spacing > 0n);
  const pool = '0x' + [BigInt(a), BigInt(b), fee, spacing, 0n].map(uintWord).join('');
  requireThat(Array.isArray(i.words) && i.words.length === 13);
  const w = i.words.map(x => BigInt(fixed(x, 32)));
  requireThat(w[1] > 0n && w[1] < (1n << 128n) && w[2] === BigInt(keccak256(pool)) && w[0] === w[3]);
  requireThat(i.words[0] === fixed(s.source_salt, 32)
    && w[1] === quantity(s.source_liquidity, 128)
    && i.words[2] === fixed(s.pool_id, 32));
  const tick = n => n >= (1n << 255n) ? n - (1n << 256n) : n;
  const lo = tick(w[4]), hi = tick(w[5]);
  range(lo, hi);
  requireThat(lo % spacing === 0n && hi % spacing === 0n && w[6] <= 1n);
  requireThat(w[8] < (1n << 160n) && w[12] > 0n && w[12] < (1n << 128n));
  // The actual no-swap primitive lacks independent runtime evidence: fail closed.
  requireThat(w[7] > 0n && w[9] > 0n && w[8] > 4295128739n
    && w[8] < 1461446703485210103287273052203988822378723970342n);
  requireThat(w[10] > 0n || w[11] > 0n);
  const decimals = a === zero ? [18n, 6n] : [6n, 8n];
  const prices = [quantity(i.price0_e18, 256), quantity(i.price1_e18, 256)];
  requireThat(prices.every(p => p > 0n));
  if (policy.mode === 'validate_move') {
    // Repeat the independent 0.1% oracle minOut protection using integer math.
    const source = w[6] === 1n ? 0 : 1, output = 1 - source;
    const numerator = w[7] * prices[source] * 999n * 10n ** decimals[output];
    const denominator = 1000n * prices[output] * 10n ** decimals[source];
    requireThat(w[9] >= (numerator + denominator - 1n) / denominator);
  }
  // Ceil each token's USD debit; never round a cap downward to fit the budget.
  const usd = [w[10], w[11]].map((n, k) => {
    const scale = 10n ** decimals[k];
    return (n * prices[k] + scale - 1n) / scale;
  }).reduce((x, y) => x + y, 0n);
  requireThat(usd <= 40n * 10n ** 18n
    && usd + quantity(i.sibling_usd_e18, 256) <= 50n * 10n ** 18n);
  const spendable = [quantity(i.spendable0, 256), quantity(i.spendable1, 256)];
  // Only minimum swap output can fund the output mint; no quote/fee-growth credit.
  requireThat(w[10] + (w[6] === 1n ? w[7] : 0n) <= spendable[0] + (w[6] === 0n ? w[9] : 0n)
    && w[11] + (w[6] === 0n ? w[7] : 0n) <= spendable[1] + (w[6] === 1n ? w[9] : 0n));
  const data = moveSelector + i.words.map(x => x.slice(2)).join('');
  requireThat(keccak256(data) === fixed(i.calldata_hash, 32));
  // Ethers decode/re-encode catches noncanonical int24, bool and narrow uint words.
  const args = moveABI.decodeFunctionData('moveLiquidity', data);
  requireThat(moveABI.encodeFunctionData('moveLiquidity', args) === data);
  function envelope(tx) {
    requireThat(tx.data === data);
    // Reuse every legacy EIP1559 check without adding the selector to signing ABI.
    const placeholder = new Interface([signatures.claimFees]).encodeFunctionData('claimFees', [i.words[0]]);
    const checked = validate({...tx, data: placeholder}, {...policy, operation: 'claimFees'});
    checked.data = data;
    requireThat(checked.gasLimit <= quantity(i.max_gas, 64)
      && checked.maxFeePerGas <= quantity(i.max_fee, 256)
      && checked.maxPriorityFeePerGas <= quantity(i.max_priority, 256)
      && checked.gasLimit * checked.maxFeePerGas <= quantity(i.gas_budget_wei, 256));
    return checked;
  }
  const approved = envelope(policy.approved), actual = envelope(policy.transaction);
  same(actual, approved);
  return {structurally_valid: true, execution_authorized: false,
    ...(policy.mode === 'validate_move' ? {validation: 'controller_move_v1',
      block_hash: s.block_hash, expires_at: i.expires_at} : {}),
    inclusion: 'UNPROVEN', blocker: inclusionBlocker, calldata_hash: i.calldata_hash};
}
function boundedPolicy(policy) {
  const extra = policy.mode === 'sign' ? ['key_fd','passphrase_fd','transaction']
    : policy.mode === 'verify' ? ['raw_transaction'] : ['transaction'];
  exact(policy, ['mode','approved','expected_sender','manager','operation','bounded_move',...extra]);
  requireThat(['sign','verify','check_bounded'].includes(policy.mode) && policy.operation === 'moveLiquidity');
  const b = policy.bounded_move;
  exact(b, ['version','intent','snapshot','costs']);
  requireThat(b.version === 'goalsafe_bounded_move_v1');
  const i = b.intent, s = b.snapshot, c = b.costs;
  inspectMove({mode:'validate_move', approved:policy.approved,
    transaction:policy.transaction ?? policy.approved, expected_sender:policy.expected_sender,
    manager:policy.manager, operation:policy.operation, intent:i, snapshot:s});
  exact(c, ['network_budget_wei','l1_upper_wei','operator_upper_wei','eth_usd_e8',
    'remaining_budget_wei','all_in_limit_e18','observed_loss_e18']);
  const n = Object.fromEntries(Object.entries(c).map(([k,v])=>[k,quantity(v,256)]));
  const w = i.words.map(x=>BigInt(x));
  const source = w[6] === 1n ? 0 : 1, output = 1-source;
  requireThat(i['currency'+source] === usdc);
  requireThat(quantity(i.expires_at,64)-quantity(s.now,64) > 0n
    && quantity(i.expires_at,64)-quantity(s.now,64) <= 60n);
  const network = n.network_budget_wei;
  requireThat(n.l1_upper_wei > 0n && n.eth_usd_e8 > 0n);
  requireThat(quantity(policy.approved.gasLimit,64)*quantity(policy.approved.maxFeePerGas,256)
    +2n*(n.l1_upper_wei+n.operator_upper_wei) <= network);
  requireThat(network > 0n && network <= n.remaining_budget_wei && n.remaining_budget_wei <= 10n**15n);
  requireThat(network*n.eth_usd_e8 <= 10n**24n);
  const decimals = i.currency0 === zero ? [18n,6n] : [6n,8n];
  const prices = [quantity(i.price0_e18,256),quantity(i.price1_e18,256)];
  const ceil = (a,b)=>(a+b-1n)/b;
  const dust = prices.reduce((a,p,k)=>a+ceil(p,10n**decimals[k]),0n);
  const worst = ceil(w[7]*prices[source],10n**decimals[source])
    - w[9]*prices[output]/(10n**decimals[output])+dust;
  const loss = worst > n.observed_loss_e18 ? worst : n.observed_loss_e18;
  requireThat(ceil(network*n.eth_usd_e8,10n**8n)+loss <= n.all_in_limit_e18);
  function envelope(tx) {
    const placeholder = new Interface([signatures.claimFees]).encodeFunctionData('claimFees',[i.words[0]]);
    const v = validate({...tx,data:placeholder},{...policy,operation:'claimFees'});
    v.data = tx.data;
    return v;
  }
  return {approved:envelope(policy.approved), transaction:envelope(policy.transaction ?? policy.approved),
    receipt:{calldata_hash:i.calldata_hash, expires_at:i.expires_at,
      block_hash:s.block_hash, validation:b.version}};
}
// TOPUP is an action-specific policy: never route it through OPEN validation.
function topupPolicy(policy) {
  const extra = policy.mode === 'sign' ? ['key_fd','passphrase_fd','transaction']
    : policy.mode === 'verify' ? ['raw_transaction'] : ['transaction'];
  exact(policy,['mode','approved','expected_sender','manager','operation','action','topup',...extra]);
  requireThat(['sign','verify','check_topup'].includes(policy.mode)
    && policy.action === 'TOPUP' && policy.operation === 'allocate');
  const b = policy.topup;
  exact(b,['version','manager','operator','implementation','manager_code','block_number',
    'block_hash','block_timestamp','now','expires_at','pool','position','price0_e18',
    'price1_e18','confirmed_usdc_raw','free_usdc_raw','old_usd_e18','sibling_usd_e18',
    'max_gas','max_fee','max_priority','costs','calldata']);
  requireThat(b.version === 'goalsafe_bounded_topup_v1');
  requireThat(fixed(b.manager,20) === policy.manager && address(b.manager) !== implementation
    && fixed(b.operator,20) === policy.expected_sender);
  address(b.operator); address(b.manager);
  requireThat(b.implementation === implementation && b.manager_code ===
    '0x363d3d373d3d3d363d73'+implementation.slice(2)+'5af43d82803e903d91602b57fd5bf3');
  requireThat(quantity(b.block_number,64)>0n && BigInt(fixed(b.block_hash,32))>0n);
  const stamp=quantity(b.block_timestamp,64), now=quantity(b.now,64), expiry=quantity(b.expires_at,64);
  requireThat(stamp>0n && stamp<=now && now<=stamp+120n && expiry>now && expiry-now<=60n);
  const p=b.pool, pos=b.position;
  exact(p,['currency0','currency1','fee','tick_spacing','hooks']);
  exact(pos,['salt','pool_id','tick_lower','tick_upper','liquidity','opened_at']);
  const a=fixed(p.currency0,20), c=fixed(p.currency1,20);
  requireThat(((a===zero && c===usdc)||(a===usdc && c===btc)) && p.hooks===zero);
  const fee=quantity(p.fee,24), spacing=quantity(p.tick_spacing,15);
  requireThat(fee<=1000000n && spacing>0n);
  const pool='0x'+[BigInt(a),BigInt(c),fee,spacing,0n].map(uintWord).join('');
  requireThat(fixed(pos.pool_id,32)===keccak256(pool) && BigInt(fixed(pos.salt,32))>0n);
  const oldL=quantity(pos.liquidity,128), opened=quantity(pos.opened_at,64);
  requireThat(oldL>0n && opened>0n && opened<=stamp
    && Number.isSafeInteger(pos.tick_lower) && Number.isSafeInteger(pos.tick_upper));
  const data=calldata(b.calldata,'allocate');
  requireThat(data===b.calldata && data.length===10+13*64);
  const args=new Interface([signatures.allocate]).decodeFunctionData('allocate',data);
  requireThat(args[0].length===1);
  const w=args[0][0];
  requireThat(w[0]===pos.pool_id && w[1]===pos.salt && w[2]===BigInt(pos.tick_lower)
    && w[3]===BigInt(pos.tick_upper) && w[2]%spacing===0n && w[3]%spacing===0n);
  requireThat(w[5]>0n && w[5]<(1n<<127n) && w[7]>0n && w[7]<(1n<<127n)
    && w[6]>4295128739n && w[6]<1461446703485210103287273052203988822378723970342n
    && w[8]>0n && w[8]<(1n<<127n) && w[9]>0n && w[9]<(1n<<127n)
    && w[10]>0n && w[10]<(1n<<127n) && oldL+w[10]<(1n<<128n));
  const source=w[4]?0:1, out=1-source;
  requireThat([a,c][source]===usdc && w[8+out]<=w[7]);
  const gross=w[5]+w[8+source];
  requireThat(gross<=quantity(b.confirmed_usdc_raw,256) && gross<=quantity(b.free_usdc_raw,256));
  const decimals=a===zero?[18n,6n]:[6n,8n];
  const prices=[quantity(b.price0_e18,256),quantity(b.price1_e18,256)];
  requireThat(prices.every(n=>n>0n));
  const ceil=(x,y)=>(x+y-1n)/y;
  requireThat(w[7]>=ceil(w[5]*prices[source]*999n*10n**decimals[out],
    1000n*prices[out]*10n**decimals[source]));
  const increment=[w[8],w[9]].reduce((sum,n,k)=>sum+ceil(n*prices[k],10n**decimals[k]),0n);
  const old=quantity(b.old_usd_e18,256), sibling=quantity(b.sibling_usd_e18,256);
  const stableDebit=ceil(gross*prices[source],10n**decimals[source]);
  const incrementalBound=increment>stableDebit?increment:stableDebit;
  requireThat(old>0n && old+incrementalBound<=40n*10n**18n
    && old+sibling+incrementalBound<=50n*10n**18n);
  function envelope(tx) {
    const v=validate(tx,policy);
    requireThat(tx.data===data && tx.to===b.manager
      && v.gasLimit<=quantity(b.max_gas,64) && v.maxFeePerGas<=quantity(b.max_fee,256)
      && v.maxPriorityFeePerGas<=quantity(b.max_priority,256));
    return v;
  }
  const approved=envelope(policy.approved), transaction=envelope(policy.transaction??policy.approved);
  same(transaction,approved);
  exact(b.costs,['network_budget_wei','l1_upper_wei','operator_upper_wei','eth_usd_e8',
    'remaining_budget_wei','all_in_limit_e18','observed_loss_e18']);
  const n=Object.fromEntries(Object.entries(b.costs).map(([k,v])=>[k,quantity(v,256)]));
  const network=n.network_budget_wei;
  requireThat(n.l1_upper_wei>0n && n.eth_usd_e8>0n
    && approved.gasLimit*approved.maxFeePerGas+2n*(n.l1_upper_wei+n.operator_upper_wei)<=network
    && network>0n && network<=n.remaining_budget_wei && n.remaining_budget_wei<=10n**15n
    && network*n.eth_usd_e8<=10n**24n);
  const dust=prices.reduce((sum,p,k)=>sum+ceil(p,10n**decimals[k]),0n);
  const worst=ceil(w[5]*prices[source],10n**decimals[source])-w[7]*prices[out]/10n**decimals[out]+dust;
  const loss=worst>n.observed_loss_e18?worst:n.observed_loss_e18;
  requireThat(ceil(network*n.eth_usd_e8,10n**8n)+loss<=n.all_in_limit_e18);
  return {approved,transaction,receipt:{validation:b.version,calldata_hash:keccak256(data),
    block_hash:b.block_hash,expires_at:b.expires_at}};
}
function same(actual, expected) {
  for (const field of fields) {
    if (field === 'accessList') requireThat(actual[field]?.length === 0);
    else requireThat(String(actual[field]).toLowerCase() === String(expected[field]).toLowerCase());
  }
}
async function verify(raw, policy, approved) {
  requireThat(typeof raw === 'string' && /^0x02(?:[0-9a-fA-F]{2})+$/.test(raw) && raw.length <= 140000);
  // Ethers canonical serialization and viem's independent parser/recovery must agree.
  const parsed = Transaction.from(raw);
  requireThat(parsed.isSigned() && parsed.serialized.toLowerCase() === raw.toLowerCase());
  same(parsed, approved);
  const independent = parseTransaction(raw);
  same({ ...independent, type: independent.type === 'eip1559' ? 2 : -1,
         gasLimit: independent.gas, value: independent.value ?? 0n,
         maxPriorityFeePerGas: independent.maxPriorityFeePerGas ?? 0n,
         accessList: independent.accessList ?? [] }, approved);
  const sender = address(await recoverTransactionAddress({ serializedTransaction: raw }));
  requireThat(sender === address(policy.expected_sender) && sender === address(parsed.from));
  return {raw_transaction: raw.toLowerCase(), transaction_hash: keccak256(raw), sender};
}
function readBounded(fd, maximum) {
  requireThat(Number.isInteger(fd) && fd >= 3);
  const out = Buffer.alloc(maximum + 1);
  let length = 0;
  try {
    while (length < out.length) {
      const n = fs.readSync(fd, out, length, out.length - length, null);
      if (!n) break;
      length += n;
    }
    requireThat(length > 0 && length <= maximum);
    return Buffer.from(out.subarray(0, length));
  } finally { out.fill(0); }
}
async function main(policy) {
  if (['inspect_move','admit_move','validate_move'].includes(policy.mode)) {
    const result = inspectMove(policy);
    if (policy.mode === 'admit_move') throw new Error(inclusionBlocker);
    return result;
  }
  const moving = policy.operation === 'moveLiquidity' || isMove(policy.approved) || isMove(policy.transaction);
  if (Object.hasOwn(policy,'action') && policy.action !== 'TOPUP') {
    const allowed={OPEN:['allocate'],CLAIM:['claimFees'],RECENTER:['recenter','moveLiquidity']};
    requireThat(Object.hasOwn(allowed,policy.action) && allowed[policy.action].includes(policy.operation));
  }
  let approved, tx;
  if (policy.action === 'TOPUP' || Object.hasOwn(policy,'topup')) {
    const bounded=topupPolicy(policy);
    approved=bounded.approved;
    tx=bounded.transaction;
    if (policy.mode==='check_topup') return bounded.receipt;
  } else if (moving) {
    if (!policy.bounded_move) throw new Error(inclusionBlocker);
    const bounded = boundedPolicy(policy);
    approved = bounded.approved;
    tx = bounded.transaction;
    if (policy.mode === 'check_bounded') return bounded.receipt;
  } else {
    requireThat(!Object.hasOwn(policy,'bounded_move'));
    approved = validate(policy.approved, policy);
    if (policy.mode !== 'verify') tx = validate(policy.transaction, policy);
  }
  if (policy.mode === 'verify') return verify(policy.raw_transaction, policy, approved);
  requireThat(policy.mode === 'sign' && policy.key_fd !== policy.passphrase_fd);
  same(tx, approved);
  let pem, passphrase, secret;
  try {
    pem = readBounded(policy.key_fd, 16384);
    passphrase = readBounded(policy.passphrase_fd, 1024);
    requireThat(pem.toString('ascii').startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----'));
    // Match the dedicated OpenSSL single-line file; preserve all spaces.
    const line = passphrase.at(-1) === 10 ? passphrase.subarray(0, -1) : passphrase;
    requireThat(line.length > 0 && !line.includes(10) && !line.includes(13) && !line.includes(0));
    const key = crypto.createPrivateKey({ key: pem, format: 'pem', passphrase: line });
    requireThat(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'secp256k1');
    const jwk = key.export({ format: 'jwk' });
    secret = Buffer.from(jwk.d, 'base64url');
    jwk.d = '';
    requireThat(secret.length === 32);
    const wallet = new Wallet('0x' + secret.toString('hex'));
    requireThat(address(wallet.address) === address(policy.expected_sender));
    const raw = await wallet.signTransaction(tx);
    return await verify(raw, policy, approved);
  } finally {
    for (const b of [pem, passphrase, secret]) if (b) b.fill(0);
  }
}
// stdin is public payload; secret descriptors are only consumed after policy checks.
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  input += chunk;
  if (input.length > 300000) process.exit(1);
});
process.stdin.on('end', async () => {
  try { process.stdout.write(JSON.stringify(await main(JSON.parse(input)))); }
  catch (_) { process.stderr.write('offline signing or validation rejected\n'); process.exitCode = 1; }
});
