// passkey-signer.poc.ts
// One PasskeySigner. Passphrase-only constructor. No stored seed.
// Web/RN: passphrase + WebAuthn. Node: passphrase only.
// Deps: noble-secp256k1, @noble/ed25519, (optional) @noble/hashes if you prefer for keccak.

import { validateMnemonic, mnemonicToSeed } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

type Hex = `0x${string}`;

export interface PasskeyAdapter {
  isSupported(): Promise<boolean>;
  create(opts: any): Promise<any>;
  get(opts: any): Promise<any>;
}

const IS_NODE =
  typeof process !== "undefined" && !!(process as any)?.versions?.node;

export class PasskeySigner {
  readonly kind = "passkey";
  private rpId: string;
  private userId: string;
  private adapter: PasskeyAdapter;
  private passKey!: CryptoKey;

  constructor(opts: {
    rpId: string;
    userId: string;
    adapter: PasskeyAdapter;
    passphrase: string;
  }) {
    this.rpId = opts.rpId;
    this.userId = opts.userId;
    this.adapter = opts.adapter;

    const passU8 = new TextEncoder().encode(opts.passphrase);
    this.passKeyPromise = this.makePassKey(
      passU8,
      `pk:${this.rpId}:${this.userId}`
    );
  }

  // Call this once when you want to create & persist an envelope somewhere.
  public async initEnvelopeFromMnemonic(
    mnemonic: string,
    path: string
  ): Promise<string> {
    // Normalize / validate
    const norm = mnemonic.trim().toLowerCase().split(/\s+/).join(" ");
    if (!validateMnemonic(norm, wordlist)) {
      throw new Error("Invalid BIP-39 mnemonic (words or checksum)");
    }

    // BIP-39 seed (64 bytes)
    const seedBuf = await mnemonicToSeed(norm); // Uint8Array
    try {
      // Produce a stateless envelope bound to current authenticator (Web/RN asks for UV)
      const envelope = await this.encryptSeedAndPath({ seed: seedBuf, path });
      return envelope; // store this string wherever you like
    } finally {
      zero(seedBuf);
    }
  }

  private passKeyPromise: Promise<CryptoKey>;

  // Helper: collect assertion material + a stable bindingId
  private async getAssertionMaterial(): Promise<{
    material: Uint8Array;
    bindingId: string;
  }> {
    // If WebAuthn is available, prompt user; otherwise fall back to Node path
    try {
      const a = await this.adapter.get({
        publicKey: {
          // rpId: this.rpId, // optional on web; keep if you want strict match
          userVerification: "required",
          timeout: 15000,
          allowCredentials: [],
          challenge: randChallenge(),
        },
      });
      const chunks: Uint8Array[] = [];
      if (a.authenticatorData) chunks.push(new Uint8Array(a.authenticatorData));
      if (a.clientDataJSON) chunks.push(new Uint8Array(a.clientDataJSON));
      if (a.signature) chunks.push(new Uint8Array(a.signature));
      const material = cat(...chunks);
      // Prefer rawId as bindingId if present; else derive from material
      const bindingId = a.rawId
        ? b64urlFromAB(a.rawId)
        : toB64(await sha256(material));
      return { material, bindingId };
    } catch {
      // Node/CI fallback: deterministic bindingId & material (no WebAuthn)
      const m = new TextEncoder().encode(`node:${this.rpId}:${this.userId}`);
      const material = await sha256(m);
      const bindingId = toB64(material); // any stable string works
      return { material, bindingId };
    }
  }

  /** Encrypt a payload {seed, path} and return an envelope string you can persist anywhere. */
  public async encryptSeedAndPath(payload: {
    seed: Uint8Array;
    path: string;
  }): Promise<string> {
    // Derive a KEK = HKDF(assertionMaterial, info="kek:rpId:bindingId")
    const { material, bindingId } = await this.getAssertionMaterial();
    const kekBytes = await hkdfRaw(
      material,
      new TextEncoder().encode(`kek:${this.rpId}:${bindingId}`),
      32
    );
    const aesKey = await crypto.subtle.importKey(
      "raw",
      asAB(kekBytes),
      "AES-GCM",
      false,
      ["encrypt"]
    );
    zero(kekBytes);

    const json = JSON.stringify({
      seed_b64: toB64(payload.seed),
      path: payload.path,
    });
    const ct = await aeadEncryptKey(
      aesKey,
      new TextEncoder().encode(json),
      new TextEncoder().encode(`${this.rpId}::${bindingId}`)
    );

    // Return a self-contained envelope (JSON string)
    const envelope = {
      v: 1,
      rpId: this.rpId,
      bindingId,
      ct_b64: toB64(ct),
    };
    return JSON.stringify(envelope);
  }

  /** Decrypt an envelope (created by encryptSeedAndPath) and return {seed, path}. */
  public async decryptSeedAndPath(
    envelopeStr: string
  ): Promise<{ seed: Uint8Array; path: string }> {
    const env = JSON.parse(envelopeStr) as {
      v: number;
      rpId: string;
      bindingId: string;
      ct_b64: string;
    };
    if (env.v !== 1) throw new Error("Unsupported envelope version");
    if (env.rpId !== this.rpId) throw new Error("rpId mismatch");

    // Get a fresh assertion (or Node fallback) to re-derive KEK
    const { material, bindingId } = await this.getAssertionMaterial();
    if (bindingId !== env.bindingId)
      throw new Error("bindingId mismatch (wrong authenticator?)");

    const kekBytes = await hkdfRaw(
      material,
      new TextEncoder().encode(`kek:${this.rpId}:${bindingId}`),
      32
    );
    const aesKey = await crypto.subtle.importKey(
      "raw",
      asAB(kekBytes),
      "AES-GCM",
      false,
      ["decrypt"]
    );
    zero(kekBytes);

    const ct = fromB64(env.ct_b64);
    const pt = await aeadDecryptKey(
      aesKey,
      ct,
      new TextEncoder().encode(`${this.rpId}::${bindingId}`)
    );
    const obj = JSON.parse(new TextDecoder().decode(pt)) as {
      seed_b64: string;
      path: string;
    };
    const seed = fromB64(obj.seed_b64);
    return { seed, path: obj.path };
  }

  private async makePassKey(
    passBytes: Uint8Array,
    saltContext: string
  ): Promise<CryptoKey> {
    // PBKDF2(passphrase) -> AES-GCM key (non-extractable)
    const base = await crypto.subtle.importKey(
      "raw",
      asAB(await sha256(passBytes)),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    zero(passBytes);
    const salt = new TextEncoder().encode(saltContext);
    const key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: asAB(salt),
        iterations: 100_000,
        hash: "SHA-256",
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    this.passKey = key; // non-extractable; no passphrase stored
    return key;
  }

  async ensureRegistered(): Promise<void> {
    // Optional: create a passkey credential (Web/RN). Skips on Node.
    if (IS_NODE) return;
    try {
      await this.adapter.get({
        publicKey: {
          rpId: this.rpId,
          userVerification: "required",
          timeout: 6000,
          allowCredentials: [],
          challenge: randChallenge(),
        },
      });
    } catch {
      await this.adapter.create({
        publicKey: {
          rp: { id: this.rpId, name: this.rpId },
          user: {
            id: new TextEncoder().encode(this.userId),
            name: this.userId,
            displayName: this.userId,
          },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          challenge: rand(32),
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required",
          },
          attestation: "none",
          timeout: 30000,
        },
      });
    }
  }
}

/* ----------------------- Crypto helpers ----------------------- */
function b64urlFromAB(ab: ArrayBuffer): string {
  const s = toB64(new Uint8Array(ab));
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const randChallenge = () => crypto.getRandomValues(new Uint8Array(32));

async function aeadEncryptKey(
  key: CryptoKey,
  pt: Uint8Array,
  aadBuf: Uint8Array
): Promise<Uint8Array> {
  const iv = rand(12);
  const ctab = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: asAB(iv), additionalData: asAB(aadBuf) },
    key,
    asAB(pt)
  );
  const ct = new Uint8Array(ctab);
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return out;
}

async function aeadDecryptKey(
  key: CryptoKey,
  blob: Uint8Array,
  aadBuf: Uint8Array
): Promise<Uint8Array> {
  const iv = blob.slice(0, 12);
  const ct = blob.slice(12);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: asAB(aadBuf) },
    key,
    asAB(ct)
  );
  return new Uint8Array(pt);
}

// sha256 (WebCrypto)
async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest("SHA-256", asAB(data));
  return new Uint8Array(buf);
}

// HKDF raw bits (POC; zero salt is fine here because input is already MACed)
async function hkdfRaw(
  ikm: Uint8Array,
  info: Uint8Array,
  len: number
): Promise<Uint8Array> {
  const salt = new Uint8Array(32);
  const baseKey = await crypto.subtle.importKey(
    "raw",
    asAB(ikm),
    { name: "HKDF" },
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: asAB(salt), info: asAB(info) },
    baseKey,
    len * 8
  );
  return new Uint8Array(bits);
}

// Uint8Array -> ArrayBuffer (never SharedArrayBuffer)
function asAB(u8: Uint8Array): ArrayBuffer {
  if (
    typeof ArrayBuffer !== "undefined" &&
    u8.buffer instanceof ArrayBuffer &&
    u8.byteOffset === 0 &&
    u8.byteLength === u8.buffer.byteLength
  ) {
    return u8.buffer;
  }
  return u8.slice().buffer;
}

// bytes utils
function rand(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
function zero(b: Uint8Array) {
  b.fill(0);
}
function cat(...arrs: Uint8Array[]): Uint8Array {
  const l = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(l);
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

// secp256k1 helpers
const n = BigInt(
  "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
);
function toB64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    // Node.js
    return Buffer.from(bytes).toString("base64");
  } else if (typeof btoa !== "undefined") {
    // Browsers / RN (Hermes / JSC expose atob/btoa)
    let binary = "";
    const chunk = 0x8000; // avoid call stack overflow for big arrays
    for (let i = 0; i < bytes.length; i += chunk) {
      const sub = bytes.subarray(i, i + chunk);
      binary += String.fromCharCode.apply(null, Array.from(sub));
    }
    return btoa(binary);
  } else {
    throw new Error("No base64 encoder available in this environment");
  }
}

function fromB64(str: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    // Node.js
    return new Uint8Array(Buffer.from(str, "base64"));
  } else if (typeof atob !== "undefined") {
    // Browsers / RN
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } else {
    throw new Error("No base64 decoder available in this environment");
  }
}

/* ----------------------- Web adapter ----------------------- */
export const webAdapter: PasskeyAdapter = {
  async isSupported() {
    return !!(navigator as any).credentials?.create;
  },
  async create(opts) {
    return await (navigator as any).credentials.create(opts);
  },
  async get(opts) {
    console.log("get");
    console.log("opts", opts);
    console.log("navigator", navigator);
    console.log("navigator.credentials", navigator.credentials);
    return await (navigator as any).credentials.get(opts);
  },
};

/* ----------------------- RN adapter (pseudo) -----------------------
import { Passkey } from 'react-native-passkey';
export const rnAdapter: PasskeyAdapter = {
  async isSupported() { return true; },
  async create(opts) { return await (Passkey as any).create(opts.publicKey); },
  async get(opts)    { return await (Passkey as any).get(opts.publicKey); },
};
------------------------------------------------------------------- */
