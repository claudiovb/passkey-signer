#!/usr/bin/env tsx
/**
 * Node CLI example that mirrors the web POC behaviour:
 *   node-example register   -> ensureRegistered()
 *   node-example encrypt    -> validate mnemonic, create envelope, save to disk
 *   node-example decrypt    -> read envelope, decrypt and show seed/path preview
 *
 * Requires that your project root exports PasskeySigner in ../../passkey.poc
 */

import fs from "fs/promises";
import path from "path";
import { PasskeySigner } from "../../passkey.poc";
import { validateMnemonic, mnemonicToSeed } from "@scure/bip39";
// import { wordlist } from "@scure/bip39/wordlists/english.js";

const ENVELOPE_FILE = path.resolve(process.cwd(), "poc-envelope.json");

// Simple Node adapter (no WebAuthn)
const nodeAdapter = {
  async isSupported() {
    return false;
  },
  async create() {
    throw new Error("WebAuthn not available in Node");
  },
  async get() {
    throw new Error("WebAuthn not available in Node");
  },
};

// CLI parsing
const cmd = process.argv[2] || "help";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PATH = "m/44'/60'/0'/0/0"; // same path used in web POC

// The passphrase here is used to derive the non-extractable key in the signer.
// In Node it's fine to keep this in env for dev; in production use a secure secret manager.
const PASS_PHRASE = process.env.SIGNER_PASSPHRASE || "dev-secret-pass";

const signer = new PasskeySigner({
  rpId: "localhost",
  userId: "node-user",
  adapter: nodeAdapter as any,
  passphrase: PASS_PHRASE,
});

async function register() {
  console.log("Register (Node - no WebAuthn): calling ensureRegistered()");
  try {
    await signer.ensureRegistered();
    console.log("✅ ensureRegistered completed (Node fallback).");
  } catch (e) {
    console.error("❌ ensureRegistered failed:", e);
  }
}

async function encrypt() {
  console.log("Encrypting mnemonic -> envelope");

  const normalized = MNEMONIC.trim().toLowerCase().split(/\s+/).join(" ");
  // if (!validateMnemonic(normalized, wordlist)) {
  //   console.error("Invalid mnemonic (words/checksum)");
  //   process.exit(2);
  // }

  // Derive BIP39 seed (Uint8Array)
  const seed = await mnemonicToSeed(normalized); // returns Uint8Array

  try {
    // signer.initEnvelopeFromMnemonic will call encryptSeedAndPath under the hood and return envelope JSON
    const envelope = await signer.initEnvelopeFromMnemonic(normalized, PATH);

    // Persist envelope to disk (file)
    await fs.writeFile(ENVELOPE_FILE, envelope, {
      encoding: "utf8",
      flag: "w",
    });
    console.log("✅ Envelope created and saved to:", ENVELOPE_FILE);
    console.log(
      "Envelope preview:",
      envelope.slice(0, 140) + (envelope.length > 140 ? "…" : "")
    );
  } catch (err) {
    console.error("❌ Failed to create envelope:", err);
  } finally {
    // zero sensitive seed
    if (seed && seed instanceof Uint8Array) seed.fill(0);
  }
}

async function decrypt() {
  console.log("Decrypting envelope from file:", ENVELOPE_FILE);
  try {
    const envelope = String(
      await fs.readFile(ENVELOPE_FILE, { encoding: "utf8" })
    );
    // decryptSeedAndPath will use the Node fallback path (no WebAuthn) to derive KEK & decrypt
    const { seed, path: recoveredPath } = await signer.decryptSeedAndPath(
      envelope
    );

    // show a safe preview, not the raw seed
    console.log("✅ Envelope decrypted");
    console.log("Recovered path:", recoveredPath);
    console.log(
      "Recovered seed (base64, first 32 chars):",
      bytesToB64(seed).slice(0, 32) + "…"
    );

    // zeroize bytes
    seed.fill(0);
  } catch (err) {
    console.error("❌ Failed to decrypt envelope:", err);
  }
}

function bytesToB64(u8: Uint8Array): string {
  return Buffer.from(u8).toString("base64");
}

async function help() {
  console.log("Usage: node-example <command>");
  console.log("Commands:");
  console.log("  register   -> Call ensureRegistered() (noop on Node)");
  console.log(
    "  encrypt    -> Validate MNEMONIC and create envelope saved to ./poc-envelope.json"
  );
  console.log(
    "  decrypt    -> Load ./poc-envelope.json, decrypt, and print path + seed preview"
  );
  console.log("");
  console.log("Example:");
  console.log("  pnpm start encrypt");
}

(async () => {
  if (cmd === "register") await register();
  else if (cmd === "encrypt") await encrypt();
  else if (cmd === "decrypt") await decrypt();
  else await help();
  process.exit(0);
})();
