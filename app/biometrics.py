"""Small, explicit 1:1 face comparison and facial-action classifier.

The three model files are fetched by scripts/download_models.py. Scores are
prototype settings, not measured operating points for a real population.
"""

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
import os

import cv2
import mediapipe as mp
import numpy as np
from PIL import Image

from app.errors import ApiError
from app.schemas import DuressSignal, Identity


FACE_THRESHOLD = 0.42
ACTION_HIGH = 0.65
ACTION_LOW = 0.35
MAX_FACE_IMAGE_EDGE = 640


@dataclass(frozen=True)
class BiometricDecision:
    identity: Identity
    duress_signal: DuressSignal


def model_directory() -> Path:
    return Path(os.environ.get("BACKEND_MODEL_DIR", Path(__file__).resolve().parents[1] / "models"))


def require_models() -> Path:
    directory = model_directory()
    for name in (
        "face_detection_yunet_2023mar.onnx",
        "face_recognition_sface_2021dec.onnx",
        "face_landmarker.task",
    ):
        if not (directory / name).is_file():
            raise ApiError(503, "models_unavailable", "Service unavailable", "Install the vision models first.")
    return directory


def _rgb(data: bytes) -> np.ndarray:
    with Image.open(BytesIO(data)) as image:
        return np.asarray(image.convert("RGB"))


class FaceAnalyzer:
    def __init__(self) -> None:
        directory = require_models()
        self.detector = cv2.FaceDetectorYN.create(
            str(directory / "face_detection_yunet_2023mar.onnx"), "", (320, 320), 0.9, 0.3, 5000
        )
        self.recognizer = cv2.FaceRecognizerSF.create(
            str(directory / "face_recognition_sface_2021dec.onnx"), ""
        )
        self.landmarker_path = directory / "face_landmarker.task"

    def feature(self, data: bytes) -> np.ndarray | None:
        rgb = _rgb(data)
        bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
        height, width = bgr.shape[:2]
        if max(height, width) > MAX_FACE_IMAGE_EDGE:
            scale = MAX_FACE_IMAGE_EDGE / max(height, width)
            bgr = cv2.resize(
                bgr,
                (round(width * scale), round(height * scale)),
                interpolation=cv2.INTER_AREA,
            )
            height, width = bgr.shape[:2]
        self.detector.setInputSize((width, height))
        _, faces = self.detector.detect(bgr)
        if faces is None or len(faces) != 1:
            return None
        face = faces[0]
        if face[2] < 80 or face[3] < 80:
            return None
        aligned = self.recognizer.alignCrop(bgr, face)
        return self.recognizer.feature(aligned)

    def require_reference_face(self, data: bytes) -> None:
        if self.feature(data) is None:
            raise ApiError(422, "invalid_reference_face", "Invalid reference", "Use a clear photo with exactly one face.")

    def _score(self, left: np.ndarray, right: np.ndarray) -> float:
        return float(self.recognizer.match(left, right, cv2.FaceRecognizerSF_FR_COSINE))

    def _action(self, data: bytes, action: str | None) -> DuressSignal:
        if action is None:
            return DuressSignal.NOT_ASSESSED
        options = mp.tasks.vision.FaceLandmarkerOptions(
            base_options=mp.tasks.BaseOptions(model_asset_path=str(self.landmarker_path)),
            num_faces=1,
            output_face_blendshapes=True,
        )
        with mp.tasks.vision.FaceLandmarker.create_from_options(options) as landmarker:
            image = mp.Image(image_format=mp.ImageFormat.SRGB, data=_rgb(data))
            result = landmarker.detect(image)
        if len(result.face_landmarks) != 1 or len(result.face_blendshapes) != 1:
            return DuressSignal.NOT_ASSESSED
        scores = {item.category_name: item.score for item in result.face_blendshapes[0]}
        if action == "smile":
            left, right = scores.get("mouthSmileLeft"), scores.get("mouthSmileRight")
            if left is None or right is None:
                return DuressSignal.NOT_ASSESSED
            if left >= ACTION_HIGH and right >= ACTION_HIGH:
                return DuressSignal.DETECTED
            if left <= ACTION_LOW and right <= ACTION_LOW:
                return DuressSignal.NOT_DETECTED
        elif action in ("left_eye_closed", "right_eye_closed"):
            target = "eyeBlinkLeft" if action == "left_eye_closed" else "eyeBlinkRight"
            other = "eyeBlinkRight" if action == "left_eye_closed" else "eyeBlinkLeft"
            target_score, other_score = scores.get(target), scores.get(other)
            if target_score is None or other_score is None:
                return DuressSignal.NOT_ASSESSED
            if target_score >= ACTION_HIGH and other_score <= ACTION_LOW:
                return DuressSignal.DETECTED
            if target_score <= ACTION_LOW and other_score <= ACTION_LOW:
                return DuressSignal.NOT_DETECTED
        return DuressSignal.NOT_ASSESSED

    def analyze(
        self, reference: bytes | None, face_photo: bytes, action_photo: bytes,
        action: str | None,
    ) -> BiometricDecision:
        if reference is None:
            return BiometricDecision(Identity.INCONCLUSIVE, DuressSignal.NOT_ASSESSED)
        reference_feature = self.feature(reference)
        face_feature = self.feature(face_photo)
        action_feature = self.feature(action_photo)
        if any(feature is None for feature in (reference_feature, face_feature, action_feature)):
            return BiometricDecision(Identity.INCONCLUSIVE, DuressSignal.NOT_ASSESSED)
        if self._score(reference_feature, face_feature) < FACE_THRESHOLD or self._score(
            reference_feature, action_feature
        ) < FACE_THRESHOLD:
            return BiometricDecision(Identity.NO_MATCH, DuressSignal.NOT_ASSESSED)
        return BiometricDecision(Identity.MATCH, self._action(action_photo, action))
