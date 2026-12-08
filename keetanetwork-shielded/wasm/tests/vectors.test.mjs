// Checks the Node.js package (pkg-node) against the published vectors.
import assert from "node:assert/strict"
import { createRequire } from "node:module"
import { readFileSync } from "node:fs"
import { createHash } from "node:crypto"

const require = createRequire(import.meta.url)
const w = require("../pkg-node/keetanetwork_shielded_wasm.js")
const dir = new URL("../../vectors/", import.meta.url)
const load = (name) => JSON.parse(readFileSync(new URL(`${name}.json`, dir), "utf8"))
const h = (s) => Uint8Array.from(Buffer.from(s, "hex"))
const hx = (b) => Buffer.from(b).toString("hex")

const config = load("config")
assert.equal(hx(w.configHash()), config.configHash)

for (const k of load("keys").keys) {
	const d = w.deriveKeys(h(k.seed), BigInt(k.networkId), k.account)
	assert.equal(hx(d.ask), k.ask)
	assert.equal(hx(d.nk), k.nk)
	assert.equal(hx(d.ownerTag), k.ownerTag)
	assert.equal(hx(d.dkSeed), k.dkSeed)
	assert.equal(w.addressEncode(BigInt(k.networkId), d.ownerTag, d.ek), k.address)
	assert.equal(hx(w.storeKey(h(k.seed), BigInt(k.networkId), k.account)), k.storeKey)
	const a = w.addressDecode(k.address)
	assert.equal(a.networkId, BigInt(k.networkId))
	assert.equal(hx(a.ownerTag), k.ownerTag)
}
for (const bad of load("keys").badAddresses) {
	assert.throws(() => w.addressDecode(bad.text), undefined, bad.reason)
}

for (const n of load("notes").notes) {
	const c = w.noteCommit(BigInt(n.value), h(n.ownerTag), h(n.rseed))
	assert.equal(hx(c.rho), n.rho)
	assert.equal(hx(c.rcm), n.rcm)
	assert.equal(hx(c.inner), n.inner)
	assert.equal(hx(c.cm), n.cm)
	for (const x of n.nullifiers) {
		assert.equal(hx(w.nullifier(h(n.nk), c.rho, x.position)), x.nf)
	}
	assert.equal(hx(w.notePlaintext(BigInt(n.value), h(n.rseed), h(n.memo))), n.plaintext)
}

const hp = load("hpke")
const s = hp.seal
const ct = w.noteSeal(h(s.ek), h(s.ikmE), BigInt(s.networkId), h(s.poolId), h(s.cm), h(s.plaintext))
assert.equal(hx(ct), s.ct)
assert.equal(hx(w.noteOpen(h(s.dkSeed), BigInt(s.networkId), h(s.poolId), h(s.cm), ct)), s.plaintext)
for (const r of hp.rejected) {
	const info = h(r.info)
	const network = info.subarray(info.length - 40, info.length - 32)
	const pool = info.subarray(info.length - 32)
	const opened = w.noteOpen(h(r.dkSeed), Buffer.from(network).readBigUInt64BE(), pool, h(r.cm), h(r.ct))
	assert.equal(opened, undefined, r.reason)
}

const keys0 = load("keys").keys[0]
const k0 = w.deriveKeys(h(keys0.seed), BigInt(keys0.networkId), 0)
const found = w.scanBatch(k0.dkSeed, k0.ownerTag, k0.nk, BigInt(s.networkId), h(s.poolId), [
	{ leaf: 0, cm: h(s.cm), ct: h(hp.rejected[3].ct) },
	{ leaf: 7, cm: h(s.cm), ct },
	{ leaf: 8, cm: h(hp.rejected[1].cm), ct }
])
assert.equal(found.length, 1)
assert.equal(found[0].leaf, 7)
const parsed = w.notePlaintextParse(h(s.plaintext))
assert.equal(found[0].value, parsed.value)

const tree = load("tree")
const t = new w.Tree()
assert.equal(hx(t.root()), tree.emptyRoot)
const witnesses = []
for (const a of tree.appends) {
	for (const x of witnesses) {
		x.append(h(a.leaf))
	}
	assert.equal(t.append(h(a.leaf)), a.index)
	witnesses.push(t.witness(a.index))
	assert.equal(hx(t.root()), a.root)
	for (const [i, x] of witnesses.entries()) {
		assert.equal(hx(x.path()), a.witnesses[i].path.join(""))
		assert.equal(hx(x.root()), a.root)
	}
}
assert.equal(hx(w.Tree.fromBytes(t.toBytes()).root()), hx(t.root()))
assert.equal(hx(w.Witness.fromBytes(witnesses[3].toBytes()).path()), hx(witnesses[3].path()))

const b = load("binding")
const instr = load("instructions")
for (const [i, sp] of b.spends.entries()) {
	const data = h(instr.instructions[2 + i].data)
	const ct0 = h(instr.instructions[2 + i].ct0)
	const ct1 = h(instr.instructions[2 + i].ct1)
	const d = w.bindingDigest(sp.op, h(b.poolId), h(sp.recipient), h(sp.relayer), BigInt(sp.expiryMs), ct0, ct1)
	assert.equal(hx(d), sp.d)
	const pv = w.publicValues(h(sp.root), h(sp.nf0), h(sp.nf1), h(sp.cm0), h(sp.cm1), BigInt(sp.amount), BigInt(sp.fee), d)
	assert.equal(hx(pv), sp.publicValuesBytes)
	assert.equal(hx(w.spendPublicValues(data, h(b.poolId))), sp.publicValuesBytes)
	const fields = w.spendParse(data)
	assert.equal(hx(w.spendInstruction(fields, fields.ct0, fields.ct1, fields.proof)), hx(data))
	assert.equal(hx(w.poolId(BigInt(b.networkId), h(b.pool), h(b.salt))), b.poolId)
}
const dep = instr.instructions[1]
assert.equal(hx(w.depositInstruction(h(dep.inner), h(dep.ct))), dep.data)
assert.equal(w.memoText(w.memoFromText("hello")), "hello")
assert.equal(w.memoText(w.memoFromText("")), "")

const spend = load("spend")
assert.equal(spend.configHash, config.configHash)
const jsWitness = (x) => ({
	inputs: x.inputs.map((i) => ({
		value: BigInt(i.value),
		ask: h(i.ask),
		nk: h(i.nk),
		rseed: h(i.rseed),
		position: i.position,
		path: h(i.path.join(""))
	})),
	outputs: x.outputs.map((o) => ({ value: BigInt(o.value), ownerTag: h(o.owner_tag), rseed: h(o.rseed) })),
	amount: BigInt(x.amount),
	fee: BigInt(x.fee),
	d: h(x.d),
	root: h(x.root)
})
const sha256 = (b) => createHash("sha256").update(b).digest("hex")
for (const c of spend.cases) {
	const witness = jsWitness(c.witness)
	assert.equal(hx(w.witnessPublicValues(witness)), c.publicValues, c.name)
	const started = performance.now()
	const proof = w.proveSpend(witness, h(c.rngSeed), h(c.mmcsSeed))
	const ms = performance.now() - started
	assert.equal(proof.length, c.proofLength, c.name)
	assert.equal(sha256(proof), c.proofSha256, c.name)
	const data = readFileSync(new URL(c.file, dir))
	assert.equal(hx(data.subarray(0, 256)), c.publicValues, c.name)
	assert.equal(hx(data.subarray(256)), hx(proof), c.name)
	assert.equal(w.verifySpend(h(c.publicValues), proof), true, c.name)
	const changed = h(c.publicValues)
	changed[40] ^= 1
	assert.equal(w.verifySpend(changed, proof), false, c.name)
	const altered = Uint8Array.from(proof)
	altered[altered.length - 100] ^= 1
	assert.equal(w.verifySpend(h(c.publicValues), altered), false, c.name)
	assert.equal(w.verifySpend(h(c.publicValues).subarray(4), proof), false, c.name)
	console.log(`${c.name}: proved in ${Math.round(ms)} ms, ${proof.length} bytes`)
}
const unbalanced = jsWitness(spend.cases[0].witness)
unbalanced.outputs[0].value += 1n
assert.throws(() => w.proveSpend(unbalanced, h(spend.cases[0].rngSeed), h(spend.cases[0].mmcsSeed)), /prove:/)

console.log(`${w.version()}: vectors pass`)
