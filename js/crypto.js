// crypto.js — real AES-GCM encryption of SOS alert packets (WebCrypto).
//
// What is real here: the alert packet (transcript + location) is encrypted
// with AES-256-GCM on the sender's device before it is stored. Only the
// ciphertext, IV and a SHA-256 fingerprint are saved with the alert. The
// triage operator view decrypts it with the locally stored key, which
// demonstrates the full encrypt -> store -> decrypt round-trip.
//
// Honest limitation (say this in the viva): in this standalone demo the
// AES key is generated and kept in this browser's localStorage, so anyone
// with access to this browser profile could decrypt. In production the key
// would be wrapped to the responder/operator's public key (asymmetric
// encryption) so the sender's device never holds a key that can read other
// people's alerts, and keys would live in a proper key store — never in
// localStorage. WebCrypto requires a secure context: https:// or
// http://localhost.

import { KEYS, readJSON, writeJSON } from "./storage.js";

const subtle = () => {
  if (!globalThis.crypto?.subtle) {
    throw new Error(
      "WebCrypto is unavailable. Open the app via http://localhost or HTTPS (not file://)."
    );
  }
  return globalThis.crypto.subtle;
};

const toBase64 = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)));

const fromBase64 = (text) =>
  Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** Load the device AES key, creating and persisting one on first use. */
export async function getOrCreateKey() {
  const savedJwk = readJSON(KEYS.cryptoKey, null);
  if (savedJwk) {
    return subtle().importKey("jwk", savedJwk, { name: "AES-GCM" }, true, [
      "encrypt",
      "decrypt",
    ]);
  }
  const key = await subtle().generateKey(
    { name: "AES-GCM", length: 256 },
    true, // extractable so the demo can persist it; see limitation above
    ["encrypt", "decrypt"]
  );
  writeJSON(KEYS.cryptoKey, await subtle().exportKey("jwk", key));
  return key;
}

/**
 * Encrypt a JSON-serialisable packet.
 * Returns { iv, ciphertext, fingerprint } — all base64/hex strings that are
 * safe to store or transmit. The fingerprint is a SHA-256 hash of the
 * ciphertext, useful to prove the packet was not altered.
 */
export async function encryptPacket(packet) {
  const key = await getOrCreateKey();
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(packet));
  const ciphertext = await subtle().encrypt(
    { name: "AES-GCM", iv },
    key,
    plaintext
  );
  const digest = await subtle().digest("SHA-256", ciphertext);
  const fingerprint = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return { iv: toBase64(iv), ciphertext: toBase64(ciphertext), fingerprint };
}

/** Decrypt a packet produced by encryptPacket (triage-operator demo). */
export async function decryptPacket({ iv, ciphertext }) {
  const key = await getOrCreateKey();
  const plaintext = await subtle().decrypt(
    { name: "AES-GCM", iv: fromBase64(iv) },
    key,
    fromBase64(ciphertext)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}
