# passkey-signer

# Passkey Global POC

> **Goal**: A single `PasskeySigner` implementation that works **across all environments** — Web, Node, and Mobile (Expo/React Native) — to handle passkeys, encryption, and signing for multiple chains (EVM, BTC, TON, etc).

This repo is a proof-of-concept to validate a cross-platform signer design.  
It avoids platform-specific SDKs (e.g. `react-native-passkey`) and instead implements a portable abstraction layer.

---

## ✨ Features

- **One Signer API**: `PasskeySigner` with `signMessage`, `getAddress`, `ensureRegistered`, etc.
- **Adapters**:
  - **Web** → uses native WebAuthn (`navigator.credentials`).
  - **Node** → deterministic fallback (env passphrase).
  - **Mobile (Expo)** → WebView bridge calling WebAuthn from a hosted page.
- **Seed protection**: mnemonic + derivation path wrapped into a non-extractable CryptoKey.
- **Chain modes**: PoC for Ethereum (secp256k1), Bitcoin (secp256k1), TON (ed25519).

---

## 📂 Folder Structure

passkey-global/
├─ passkey.poc.ts # core PasskeySigner implementation
├─ examples/
│ ├─ web/ # browser POC (local dev server)
│ ├─ node/ # Node.js CLI POC
│ └─ mobile-passkey/ # Expo app (Dev Client)

---

## 🚀 Getting Started

### 1. Install dependencies

At repo root:

```bash
pnpm install
```

Each example has its own package.json — install there as well if needed:
cd examples/web && pnpm install
cd examples/node && pnpm install
cd examples/mobile-passkey && pnpm install

2. Web Example

Runs in browser using native WebAuthn.

cd examples/web
pnpm start

Open http://localhost:3000 in a browser.
Use the UI to Register, Encrypt, Decrypt, and view logs.

3. Node Example

Runs a CLI demo with the signer.

cd examples/node
pnpm start

Register → ensures a signer envelope exists.

Encrypt → creates and saves an envelope (mnemonic + path).

Decrypt → restores and prints seed preview + derivation path.
