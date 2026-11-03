"""Download and verify the three public vision models used by this demo."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen
import os


MODELS = {
    "face_detection_yunet_2023mar.onnx": (
        "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx",
        "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    ),
    "face_recognition_sface_2021dec.onnx": (
        "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx",
        "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
    ),
    "face_landmarker.task": (
        "https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task",
        "64184e229b263107bc2b804c6625db1341ff2bb731874b0bcc2fe6544e0bc9ff",
    ),
}


def main() -> None:
    directory = Path(os.environ.get("BACKEND_MODEL_DIR", Path(__file__).resolve().parents[1] / "models"))
    directory.mkdir(parents=True, exist_ok=True)
    for name, (url, expected_hash) in MODELS.items():
        target = directory / name
        if target.exists() and sha256(target.read_bytes()).hexdigest() == expected_hash:
            print(f"Verified {name}")
            continue
        temporary = directory / f"{name}.download"
        try:
            with urlopen(url, timeout=180) as source, temporary.open("wb") as output:
                while chunk := source.read(1024 * 1024):
                    output.write(chunk)
            if sha256(temporary.read_bytes()).hexdigest() != expected_hash:
                raise RuntimeError(f"Checksum mismatch for {name}")
            temporary.replace(target)
            print(f"Downloaded {name}")
        finally:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
