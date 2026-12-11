"""Download and verify the multilingual Whisper small model for local ASR."""

import argparse
import hashlib
import os
from pathlib import Path

import requests

MODEL_URLS = {
    "base": (
        "https://huggingface.co/ggerganov/whisper.cpp/resolve/fb5ed9369c26eaf08392504d8446da431e0fffb9/ggml-base.bin",
        147_951_465,
        "60ed5bc3dd14eea856493d334349b405782ddcaf0028d4b5df4088345fba2efe",
    ),
    "small": (
        "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-small.bin",
        487_601_967,
        "1be3a9b2063867b937e64e2ec7483364a79917e157fa98c5d94b5c1fffea987b",
    ),
}
MODEL_DIRECTORY = Path(__file__).resolve().parents[1] / ".models" / "whisper"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as model_file:
        for chunk in iter(lambda: model_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_model(name: str) -> Path:
    url, expected_size, expected_hash = MODEL_URLS[name]
    MODEL_DIRECTORY.mkdir(parents=True, exist_ok=True)
    destination = MODEL_DIRECTORY / f"ggml-{name}.bin"
    partial = destination.with_suffix(".bin.part")

    if destination.is_file() and destination.stat().st_size == expected_size:
        if sha256_file(destination) == expected_hash:
            print(f"Verified model already exists: {destination}")
            return destination

    try:
        with requests.get(url, stream=True, timeout=(30, 180)) as response:
            response.raise_for_status()
            content_length = int(response.headers.get("content-length", "0"))
            if content_length != expected_size:
                raise RuntimeError(
                    f"Unexpected download size: server reports {content_length:,}, expected {expected_size:,} bytes."
                )
            downloaded = 0
            with partial.open("wb") as output:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        output.write(chunk)
                        downloaded += len(chunk)
                        print(f"\rDownloaded {downloaded:,} / {expected_size:,} bytes", end="", flush=True)
        print()

        if downloaded != expected_size:
            raise RuntimeError(f"Incomplete model download: received {downloaded:,} bytes.")
        actual_hash = sha256_file(partial)
        if actual_hash != expected_hash:
            raise RuntimeError(f"Model checksum mismatch: {actual_hash}")
        os.replace(partial, destination)
        print(f"Verified Whisper model saved to: {destination}")
        return destination
    finally:
        partial.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", choices=MODEL_URLS, default="base")
    download_model(parser.parse_args().model)
