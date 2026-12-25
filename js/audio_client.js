// audio_client.js — Browser WAV helper & synthetic noisy-SOS WAV generator.
// Lets examiners test real backend STFT noise reduction immediately even without a mic.

function encodeMonoWav16(samples, sampleRate) {
  const buffer = new ArrayBuffer(44 + samples.length * 2);
  const view = new DataView(buffer);

  const writeStr = (offset, str) => {
    for (let i = 0; i < str.length; i++) view.setUint8(offset + i, str.charCodeAt(i));
  };

  writeStr(0, "RIFF");
  view.setUint32(4, 36 + samples.length * 2, true);
  writeStr(8, "WAVE");
  writeStr(12, "fmt ");
  view.setUint32(16, 16, true); // PCM chunk size
  view.setUint16(20, 1, true); // PCM format
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, "data");
  view.setUint32(40, samples.length * 2, true);

  let offset = 44;
  for (let i = 0; i < samples.length; i++) {
    const s = Math.max(-1, Math.min(1, samples[i]));
    view.setInt16(offset, s < 0 ? s * 0x8000 : s * 0x7fff, true);
    offset += 2;
  }
  return new Blob([buffer], { type: "audio/wav" });
}

export async function blobToBase64(blob) {
  const buf = await blob.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

/**
 * Generates a 2.5s synthetic noisy voice-band SOS WAV sample:
 * traffic hum (90 Hz) + broadband street noise + modulated urgent speech-band bursts (650–1900 Hz).
 */
export function generateNoisySosSampleWav() {
  const sr = 16000;
  const duration = 2.5;
  const n = Math.floor(sr * duration);
  const samples = new Float32Array(n);

  for (let i = 0; i < n; i++) {
    const t = i / sr;
    // Background street hum + hiss noise
    const hum = 0.22 * Math.sin(2 * Math.PI * 95 * t);
    const hiss = (Math.random() * 2 - 1) * 0.14;
    // Urgent voice-like syllable bursts
    const burst =
      (t > 0.35 && t < 0.72) ||
      (t > 0.9 && t < 1.38) ||
      (t > 1.55 && t < 2.15);
    const env = burst ? 0.55 + 0.35 * Math.sin(2 * Math.PI * 7 * t) : 0.0;
    const voice = env * (
      0.5 * Math.sin(2 * Math.PI * (780 + 180 * Math.sin(2 * Math.PI * 4 * t)) * t) +
      0.3 * Math.sin(2 * Math.PI * 1450 * t)
    );
    samples[i] = hum + hiss + voice;
  }
  return encodeMonoWav16(samples, sr);
}

/** Record ~3 seconds from microphone as mono 16kHz PCM WAV using Web Audio API. */
export async function recordMicWav(durationMs = 3000) {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  const ctx = new AudioCtx();
  const source = ctx.createMediaStreamSource(stream);
  const processor = ctx.createScriptProcessor(4096, 1, 1);
  const chunks = [];

  processor.onaudioprocess = (ev) => {
    chunks.push(new Float32Array(ev.inputBuffer.getChannelData(0)));
  };

  source.connect(processor);
  processor.connect(ctx.destination);

  await new Promise((resolve) => setTimeout(resolve, durationMs));

  processor.disconnect();
  source.disconnect();
  stream.getTracks().forEach((t) => t.stop());
  const sr = ctx.sampleRate;
  await ctx.close();

  const totalLen = chunks.reduce((sum, c) => sum + c.length, 0);
  const merged = new Float32Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    merged.set(c, pos);
    pos += c.length;
  }
  return encodeMonoWav16(merged, sr);
}
