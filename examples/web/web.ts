import { PasskeySigner, webAdapter } from "../../passkey.poc";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

const out = document.getElementById("out") as HTMLPreElement;
const log = (...a: any[]) =>
  (out.textContent +=
    a
      .map((x) => (typeof x === "string" ? x : JSON.stringify(x, null, 2)))
      .join(" ") + "\n");

// ---- Config you can tweak for testing ----
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PATH = "m/44'/60'/0'/0/0"; // derived from your "path: 0" idea
const ENVELOPE_KEY = "poc:envelope"; // where we store the envelope JSON string

// Single signer instance (passphrase only becomes a non-extractable key)
const signer = new PasskeySigner({
  rpId: "localhost", // IMPORTANT: must match dev host
  userId: "user-123",
  adapter: webAdapter,
  passphrase: "dev-secret-pass", // used only to derive a non-extractable CryptoKey
});

// REGISTER: just make sure a passkey exists and is usable
(document.getElementById("register") as HTMLButtonElement).onclick =
  async () => {
    try {
      await signer.ensureRegistered(); // will show native passkey prompt if none exists
      log("✅ Passkey registered / available");
    } catch (e) {
      log("❌", String(e));
    }
  };

(document.getElementById("Encrypt") as HTMLButtonElement).onclick =
  async () => {
    try {
      // sanity check the mnemonic before creating the envelope
      const normalized = MNEMONIC.trim().toLowerCase().split(/\s+/).join(" ");
      if (!validateMnemonic(normalized, wordlist)) {
        throw new Error("Invalid mnemonic (words/checksum)");
      }

      // This will prompt user verification (WebAuthn) and return a JSON envelope string
      const envelope = await signer.initEnvelopeFromMnemonic(normalized, PATH);

      // Persist wherever you want. For POC: localStorage.
      localStorage.setItem(ENVELOPE_KEY, envelope);
      log("✅ Envelope created & saved to localStorage under", ENVELOPE_KEY);
      log(
        "Envelope preview:",
        envelope.slice(0, 120) + (envelope.length > 120 ? "…" : "")
      );
    } catch (e) {
      log("❌", String(e));
    }
  };

(document.getElementById("Decrypt") as HTMLButtonElement).onclick =
  async () => {
    try {
      const envelope = localStorage.getItem(ENVELOPE_KEY);
      if (!envelope)
        throw new Error(
          'No envelope found. Click "Address" first to create it.'
        );

      // Will prompt user verification again; returns { seed, path }
      const { seed, path } = await signer.decryptSeedAndPath(envelope);

      // For display: show path and a short preview of the seed (base64) — avoid dumping full secrets in logs.
      const seedB64 = bytesToB64(seed);
      log("✅ Envelope decrypted");
      log("Recovered path:", path);
      log("Recovered seed (b64, first 32 chars):", seedB64.slice(0, 32) + "…");

      // cleanup sensitive bytes
      seed.fill(0);
    } catch (e) {
      log("❌", String(e));
    }
  };

// Tiny cross-env base64 for preview (don’t import Buffer in browser)
function bytesToB64(u8: Uint8Array): string {
  if (typeof Buffer !== "undefined") return Buffer.from(u8).toString("base64");
  let s = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < u8.length; i += CHUNK)
    s += String.fromCharCode(...u8.subarray(i, i + CHUNK));
  // @ts-ignore
  return btoa(s);
}
