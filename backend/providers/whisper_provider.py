"""Local open-source speech recognition through whisper.cpp."""

import logging
import os
import hashlib
import threading
import uuid
from pathlib import Path

logger = logging.getLogger(__name__)
MODEL_NAME = os.getenv("WHISPER_MODEL", "base")
MODEL_DIRECTORY = Path(__file__).resolve().parents[2] / ".models" / "whisper"
MODEL_ARTIFACTS = {
    "base": (147_951_465, "60ed5bc3dd14eea856493d334349b405782ddcaf0028d4b5df4088345fba2efe"),
    "small": (487_601_967, "1be3a9b2063867b937e64e2ec7483364a79917e157fa98c5d94b5c1fffea987b"),
}
MODEL_PATH = MODEL_DIRECTORY / f"ggml-{MODEL_NAME}.bin"
TEMP_DIRECTORY = Path(__file__).resolve().parents[2] / ".tmp"

_model = None
_model_lock = threading.Lock()


def transcribe_wav(audio_bytes: bytes, language: str) -> str:
    """Transcribe 16-bit WAV audio; the multilingual model handles language detection/hints."""
    global _model

    from pywhispercpp.model import Model

    language_code = language.strip().split("-", 1)[0].lower()
    if len(language_code) != 2 or not language_code.isalpha():
        language_code = "auto"

    with _model_lock:
        if _model is None:
            if MODEL_NAME not in MODEL_ARTIFACTS:
                raise ValueError("WHISPER_MODEL must be 'base' or 'small'.")
            model_size, model_sha256 = MODEL_ARTIFACTS[MODEL_NAME]
            if not MODEL_PATH.is_file():
                raise FileNotFoundError(
                    f"Whisper model '{MODEL_NAME}' is missing; run `python scripts/download_whisper_model.py --model {MODEL_NAME}` first."
                )
            if MODEL_PATH.stat().st_size != model_size:
                raise RuntimeError(
                    f"Whisper model '{MODEL_NAME}' has an invalid size; rerun `python scripts/download_whisper_model.py --model {MODEL_NAME}`."
                )
            digest = hashlib.sha256()
            with MODEL_PATH.open("rb") as model_file:
                for chunk in iter(lambda: model_file.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != model_sha256:
                raise RuntimeError(
                    f"Whisper model '{MODEL_NAME}' checksum is invalid; rerun `python scripts/download_whisper_model.py --model {MODEL_NAME}`."
                )

            logger.info("Loading local Whisper %s multilingual model", MODEL_NAME)
            _model = Model(
                str(MODEL_PATH),
                print_progress=False,
                print_realtime=False,
                print_timestamps=False,
                n_threads=max(2, min(6, os.cpu_count() or 4)),
            )

        TEMP_DIRECTORY.mkdir(parents=True, exist_ok=True)
        audio_path = TEMP_DIRECTORY / f"whisper-{uuid.uuid4().hex}.wav"
        try:
            audio_path.write_bytes(audio_bytes)
            segments = _model.transcribe(
                str(audio_path),
                language=language_code,
                no_context=True,
                print_progress=False,
                print_realtime=False,
                print_timestamps=False,
            )
        finally:
            audio_path.unlink(missing_ok=True)

    return " ".join(segment.text.strip() for segment in segments if segment.text.strip()).strip()
