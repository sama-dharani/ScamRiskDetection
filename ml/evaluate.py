"""Evaluate the saved ScamShield model against the holdout test split."""

import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from ml.train import DATASET_PATH, MODEL_PATH, build_candidate_pipelines


def evaluate_saved_model() -> dict:
    """Print classification metrics on a stratified holdout split."""
    if not Path(MODEL_PATH).exists():
        raise FileNotFoundError(
            f"Saved model not found at {MODEL_PATH}. Run `python -m ml.train` first."
        )

    bundle = joblib.load(MODEL_PATH)
    model_name = bundle["model_name"]

    df = pd.read_csv(DATASET_PATH).dropna(subset=["text", "label"]).copy()
    df["target"] = (df["label"].str.strip().str.lower() == "scam").astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"],
        df["target"],
        test_size=0.2,
        random_state=42,
        stratify=df["target"],
    )

    # Evaluate an uncontaminated holdout instance of the selected architecture.
    pipeline = build_candidate_pipelines()[model_name]
    pipeline.fit(X_train, y_train)
    preds = pipeline.predict(X_test)

    report = classification_report(
        y_test, preds, target_names=["Legitimate", "Scam"], output_dict=True
    )
    matrix = confusion_matrix(y_test, preds).tolist()
    return {
        "model_name": model_name,
        "confusion_matrix": matrix,
        "classification_report": report,
    }


if __name__ == "__main__":
    output = evaluate_saved_model()
    print(json.dumps(output, indent=2))
