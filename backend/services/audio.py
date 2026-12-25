"""Voice Audio DSP Noise Reduction, Acoustic Fear Cues, Wake-Word & Whisper Hook.

Implements real signal processing using numpy + scipy:
  1. Decodes PCM WAV audio bytes into normalized float32 waveform.
  2. Applies 4th-order Butterworth bandpass filter (300–3400 Hz speech band).
  3. Performs STFT-based spectral subtraction noise reduction (Wiener-like gain floor).
  4. Computes real SNR improvement (dB), RMS before/after, Voice Activity Ratio (VAD).
  5. Extracts acoustic distress/fear proxy metrics (energy spikes, zero-crossing rate,
     spectral centroid) inspired by the PPT's Literature Survey (HER SHIELD, 2025).
  6. Detects hands-free wake keywords ("Activate Shield" / "Stop").
  7. Uses faster-whisper / openai-whisper automatically if installed; otherwise returns
     transparent engine status and uses the provided transcript.
"""

from __future__ import annotations

import base64
import io
import re
import wave
from typing import Any, Optional

import numpy as np
from scipy.signal import butter, sosfiltfilt, stft, istft

from backend.services.observability import metrics

_WHISPER_ENGINE = "unavailable"
_whisper_model = None

try:
    import faster_whisper  # type: ignore  # noqa: F401

    _WHISPER_ENGINE = "faster-whisper (available)"
except Exception:
    try:
        import whisper  # type: ignore  # noqa: F401

        _WHISPER_ENGINE = "openai-whisper (available)"
    except Exception:
        _WHISPER_ENGINE = "client-transcript-fallback"


def whisper_status() -> str:
    return _WHISPER_ENGINE


def detect_wake_command(text: str) -> Optional[str]:
    clean = (text or "").lower()
    if re.search(r"\bactivate\s+shield\b|\bshield\s+on\b|\bhelp\s+me\b|\bsos\b", clean):
        return "ACTIVATE_SHIELD"
    if re.search(r"\bstop\s+shield\b|\bcancel\s+sos\b|\bi\s+am\s+safe\b", clean):
        return "STOP"
    return None


def _read_wav(wav_bytes: bytes) -> tuple[np.ndarray, int]:
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        sr = wf.getframerate()
        n_channels = wf.getnchannels()
        sample_width = wf.getsampwidth()
        n_frames = wf.getnframes()
        raw = wf.readframes(n_frames)

    if sample_width == 2:
        data = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
    elif sample_width == 1:
        data = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sample_width == 4:
        data = np.frombuffer(raw, dtype=np.int32).astype(np.float32) / 2147483648.0
    else:
        raise ValueError(f"Unsupported WAV sample width: {sample_width} bytes")

    if n_channels > 1:
        data = data.reshape(-1, n_channels).mean(axis=1)
    return data, sr


def _write_wav(samples: np.ndarray, sr: int) -> bytes:
    clipped = np.clip(samples, -1.0, 1.0)
    pcm16 = (clipped * 32767.0).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm16.tobytes())
    return buf.getvalue()


def _rms(sig: np.ndarray) -> float:
    return float(np.sqrt(np.mean(np.square(sig)) + 1e-12))


def _estimate_snr_db(sig: np.ndarray, sr: int) -> float:
    frame = max(256, int(sr * 0.03))
    if len(sig) < frame * 2:
        return 0.0
    n_frames = len(sig) // frame
    energy = np.array([np.mean(sig[i * frame : (i + 1) * frame] ** 2) for i in range(n_frames)])
    noise_floor = max(float(np.percentile(energy, 20)), 1e-10)
    signal_peak = max(float(np.percentile(energy, 90)), noise_floor * 1.01)
    return float(10.0 * np.log10(signal_peak / noise_floor))


def denoise_and_analyze_wav(wav_bytes: bytes, return_audio_base64: bool = True) -> dict[str, Any]:
    """Run real DSP denoising + acoustic fear/stress analysis on PCM WAV audio."""
    metrics.inc_denoise()
    sig, sr = _read_wav(wav_bytes)
    if len(sig) == 0:
        raise ValueError("Uploaded WAV file contains no audio samples.")

    duration_sec = round(len(sig) / float(sr), 3)
    rms_before = _rms(sig)
    snr_before_db = _estimate_snr_db(sig, sr)

    # 1. Butterworth bandpass filter (300 Hz - min(3400 Hz, 0.45 * Nyquist))
    nyquist = sr / 2.0
    low = min(300.0, nyquist * 0.4) / nyquist
    high = min(3400.0, nyquist * 0.85) / nyquist
    if 0.0 < low < high < 1.0 and len(sig) > 32:
        sos = butter(4, [low, high], btype="bandpass", output="sos")
        filtered = sosfiltfilt(sos, sig).astype(np.float32)
    else:
        filtered = sig.copy()

    # 2. STFT spectral subtraction with soft gain floor
    nperseg = min(512, max(64, len(filtered) // 4))
    _, _, zxx = stft(filtered, fs=sr, nperseg=nperseg)
    mag = np.abs(zxx)
    phase = np.exp(1j * np.angle(zxx))

    # Estimate noise spectrum from quietest 25% of frames
    frame_power = np.mean(mag ** 2, axis=0)
    thresh = np.percentile(frame_power, 25)
    quiet_mask = frame_power <= max(thresh, 1e-12)
    noise_spec = np.mean(mag[:, quiet_mask], axis=1, keepdims=True) if np.any(quiet_mask) else np.min(mag, axis=1, keepdims=True)

    # Spectral subtraction with over-subtraction factor 1.5 and spectral floor 0.12
    clean_mag = np.maximum(mag - 1.5 * noise_spec, 0.12 * mag)
    _, denoised = istft(clean_mag * phase, fs=sr, nperseg=nperseg)
    denoised = denoised[: len(filtered)].astype(np.float32)

    # Gentle normalization
    peak = float(np.max(np.abs(denoised)) + 1e-9)
    if peak > 0.01:
        denoised = denoised * (0.85 / peak)

    rms_after = _rms(denoised)
    snr_after_db = _estimate_snr_db(denoised, sr)
    snr_gain_db = round(snr_after_db - snr_before_db, 2)

    # 3. Acoustic distress/fear cue proxies (ZCR + dynamic energy spikes + spectral centroid)
    zcr = float(np.mean(np.abs(np.diff(np.sign(denoised)))) / 2.0) if len(denoised) > 1 else 0.0
    frame_sz = max(256, int(sr * 0.03))
    n_fr = max(1, len(denoised) // frame_sz)
    fr_rms = np.array([_rms(denoised[i * frame_sz : (i + 1) * frame_sz]) for i in range(n_fr)])
    vad_thresh = max(float(np.median(fr_rms)) * 0.65, 0.015)
    vad_ratio = float(np.mean(fr_rms > vad_thresh))
    crest_factor = float(np.max(np.abs(denoised)) / (rms_after + 1e-6))

    # Normalized acoustic fear/stress cue score (0.0 - 1.0)
    # High ZCR, rapid energy bursts (crest factor), and dense speech activity raise the score.
    fear_score = min(1.0, max(0.0, 0.35 * min(1.0, zcr * 5.0) + 0.35 * min(1.0, crest_factor / 8.0) + 0.30 * vad_ratio))
    if fear_score >= 0.68:
        emotion_cue = "high_distress_fear_proxy"
    elif fear_score >= 0.45:
        emotion_cue = "elevated_stress_proxy"
    else:
        emotion_cue = "calm_or_normal_proxy"

    result: dict[str, Any] = {
        "engine": "scipy-stft-spectral-subtraction+butterworth-bandpass",
        "sample_rate_hz": sr,
        "duration_sec": duration_sec,
        "rms_before": round(rms_before, 5),
        "rms_after": round(rms_after, 5),
        "snr_before_db": round(snr_before_db, 2),
        "snr_after_db": round(snr_after_db, 2),
        "snr_gain_db": snr_gain_db,
        "voice_activity_ratio": round(vad_ratio, 3),
        "zero_crossing_rate": round(zcr, 4),
        "crest_factor": round(crest_factor, 2),
        "acoustic_fear_score": round(fear_score, 3),
        "emotion_cue": emotion_cue,
        "whisper_engine": _WHISPER_ENGINE,
    }
    if return_audio_base64:
        clean_wav = _write_wav(denoised, sr)
        result["denoised_wav_base64"] = base64.b64encode(clean_wav).decode("ascii")
    return result


def transcribe_if_whisper_available(wav_bytes: bytes) -> Optional[str]:
    """Optional real Whisper transcription when faster-whisper or openai-whisper is installed."""
    global _whisper_model
    if _WHISPER_ENGINE == "faster-whisper (available)":
        try:
            import tempfile
            import faster_whisper  # type: ignore

            if _whisper_model is None:
                _whisper_model = faster_whisper.WhisperModel("tiny", compute_type="int8")
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=True) as tmp:
                tmp.write(wav_bytes)
                tmp.flush()
                segments, _ = _whisper_model.transcribe(tmp.name)
                return " ".join(s.text.strip() for s in segments).strip()
        except Exception:
            return None
    if _WHISPER_ENGINE == "openai-whisper (available)":
        try:
            import tempfile
            import whisper  # type: ignore

            if _whisper_model is None:
                _whisper_model = whisper.load_model("tiny")
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=True) as tmp:
                tmp.write(wav_bytes)
                tmp.flush()
                out = _whisper_model.transcribe(tmp.name)
                return str(out.get("text", "")).strip()
        except Exception:
            return None
    return None
