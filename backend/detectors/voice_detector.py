"""
Audio analysis for ScamShield.

1. Decode the upload (MP3, WAV, M4A, MP4, OGG, WEBM) to 16 kHz mono with
   FFmpeg's libraries (bundled through PyAV, so no system FFmpeg is needed).
2. Measure simple acoustic features with librosa.
3. Transcribe the speech with OpenAI's Whisper "tiny" model, run through
   faster-whisper (CTranslate2, int8). This uses a fraction of the memory of
   the PyTorch version, so it fits Render's 512 MB free plan.
4. Score the transcript with the same rules as the message check.

The acoustic check is NOT a deepfake detector. It only flags unusual audio.
"""

import os

import numpy as np

from detectors.scam_detector import analyze_text


SAMPLE_RATE = 16000

# The free server has very little CPU, so only the start of long recordings
# is transcribed. Change with the SCAMSHIELD_MAX_AUDIO_SECONDS variable.
MAX_SECONDS = int(os.getenv("SCAMSHIELD_MAX_AUDIO_SECONDS", "60"))

WHISPER_MODEL_SIZE = os.getenv("SCAMSHIELD_WHISPER_MODEL", "tiny")

model = None


class AudioError(ValueError):
    """A problem with the uploaded file, explained in plain words."""


def get_model():
    """Load Whisper the first time audio is analysed, not at start-up."""
    global model
    if model is None:
        from faster_whisper import WhisperModel

        print(f"Loading Whisper ({WHISPER_MODEL_SIZE}) for audio analysis...")
        model = WhisperModel(
            WHISPER_MODEL_SIZE,
            device="cpu",
            compute_type="int8",
            cpu_threads=2
        )
    return model


def _decode(audio_path):
    """Decode with PyAV (FFmpeg libraries) to 16 kHz mono float32."""
    import av

    resampler = av.AudioResampler(format="s16", layout="mono", rate=SAMPLE_RATE)
    chunks = []

    with av.open(audio_path, mode="r") as container:
        if not container.streams.audio:
            raise AudioError("This file has no audio track.")
        stream = container.streams.audio[0]
        for frame in container.decode(stream):
            for out in resampler.resample(frame):
                chunks.append(out.to_ndarray().reshape(-1))
        for out in resampler.resample(None):
            chunks.append(out.to_ndarray().reshape(-1))

    if not chunks:
        return np.zeros(0, dtype=np.float32)

    return np.concatenate(chunks).astype(np.float32) / 32768.0


def load_audio(audio_path):
    """Decode any supported audio or video file to 16 kHz mono samples."""
    try:
        audio = _decode(audio_path)
    except AudioError:
        raise
    except Exception as error:
        raise AudioError(
            "Could not read this file as audio. "
            "Try an MP3, WAV, M4A, OGG, WEBM, OPUS, AAC, FLAC or 3GP recording."
        ) from error

    if audio is None or len(audio) == 0:
        raise AudioError("The audio file has no sound in it.")

    return np.asarray(audio, dtype=np.float32)


def calculate_audio_anomaly(audio, sample_rate):
    """
    Calculate a simple explainable audio anomaly signal.

    This is NOT a definitive AI/deepfake detector.
    It only identifies unusual acoustic characteristics.
    """
    import librosa

    # Calculate RMS energy
    rms = librosa.feature.rms(y=audio)[0]

    average_energy = float(np.mean(rms))
    energy_variation = float(np.std(rms))

    # Calculate spectral centroid
    spectral_centroid = librosa.feature.spectral_centroid(
        y=audio,
        sr=sample_rate
    )[0]

    average_centroid = float(np.mean(spectral_centroid))

    risk = 0
    reasons = []

    if average_energy < 0.001:
        reasons.append("Recording is almost silent")
    else:
        # Very low energy variation can indicate unusually uniform audio.
        if energy_variation < 0.01:
            risk += 20
            reasons.append("Low variation in audio energy")

        # Very high spectral centroid can indicate unusually bright audio.
        if average_centroid > 4000:
            risk += 15
            reasons.append("Unusual high-frequency characteristics")

    risk = min(risk, 100)

    if not reasons:
        reasons.append("No strong acoustic anomaly detected")

    return {
        "ai_voice_risk": risk,
        "confidence": "LOW",
        "reasons": reasons,
        "average_energy": round(average_energy, 5),
        "energy_variation": round(energy_variation, 5),
        "average_spectral_centroid": round(average_centroid, 2)
    }


def transcribe(audio):
    """Return (transcript, language, english_text)."""
    whisper = get_model()

    segments, info = whisper.transcribe(
        audio,
        beam_size=1,
        task="transcribe",
        condition_on_previous_text=False
    )
    transcript = " ".join(segment.text.strip() for segment in segments).strip()
    language = info.language or "unknown"

    english_text = transcript

    # Scam rules are in English, so translate other languages first.
    if transcript and language != "en" and info.language_probability >= 0.5:
        segments, _ = whisper.transcribe(
            audio,
            beam_size=1,
            task="translate",
            language=language,
            condition_on_previous_text=False
        )
        english_text = " ".join(
            segment.text.strip() for segment in segments
        ).strip() or transcript

    return transcript, language, english_text


def analyze_audio(audio_path):
    # 1. Decode the file
    audio = load_audio(audio_path)
    full_duration = len(audio) / SAMPLE_RATE

    # 2. Keep the free server responsive
    trimmed = full_duration > MAX_SECONDS
    if trimmed:
        audio = audio[: MAX_SECONDS * SAMPLE_RATE]

    # 3. Acoustic anomaly analysis
    voice_analysis = calculate_audio_anomaly(audio, SAMPLE_RATE)

    # 4. Speech transcription
    transcript, language, english_text = transcribe(audio)

    # 5. Scam-language analysis
    scam_result = analyze_text(english_text)

    if not transcript:
        scam_result["reasons"].append("No speech could be recognised")

    return {
        "transcript": transcript,
        "language": language,
        "english_text": english_text if english_text != transcript else "",

        "voice_risk": scam_result["risk_score"],

        "audio_properties": {
            "duration_seconds": round(full_duration, 2),
            "analysed_seconds": round(min(full_duration, MAX_SECONDS), 2),
            "trimmed": trimmed,
            "sample_rate": SAMPLE_RATE,
            "channels": 1
        },

        "voice_analysis": voice_analysis,

        "scam_language": scam_result
    }
