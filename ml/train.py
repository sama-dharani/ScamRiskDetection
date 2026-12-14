"""Train and compare ScamShield ML text classifiers using scikit-learn."""

import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

ML_DIR = Path(__file__).resolve().parent
DATASET_PATH = ML_DIR / "dataset" / "scam_messages.csv"
SAVED_MODELS_DIR = ML_DIR / "saved_models"
MODEL_PATH = SAVED_MODELS_DIR / "scam_detector.joblib"
METRICS_PATH = SAVED_MODELS_DIR / "metrics.json"


def build_candidate_pipelines() -> dict[str, Pipeline]:
    """Create TF-IDF + classifier pipelines for model comparison."""
    vectorizer_params = {
        "lowercase": True,
        "ngram_range": (1, 2),
        "sublinear_tf": True,
        "min_df": 1,
        "max_features": 5000,
    }

    return {
        "LogisticRegression": Pipeline(
            [
                ("tfidf", TfidfVectorizer(**vectorizer_params)),
                ("clf", LogisticRegression(max_iter=1000, C=2.0, random_state=42)),
            ]
        ),
        "MultinomialNB": Pipeline(
            [
                ("tfidf", TfidfVectorizer(**vectorizer_params)),
                ("clf", MultinomialNB(alpha=0.5)),
            ]
        ),
        "LinearSVM": Pipeline(
            [
                ("tfidf", TfidfVectorizer(**vectorizer_params)),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LinearSVC(C=1.0, random_state=42), cv=3
                    ),
                ),
            ]
        ),
    }


def train_and_save() -> dict:
    """Train candidate models, evaluate on holdout split, and save the best."""
    df = pd.read_csv(DATASET_PATH)
    df = df.dropna(subset=["text", "label"]).copy()
    df["target"] = (df["label"].str.strip().str.lower() == "scam").astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"],
        df["target"],
        test_size=0.2,
        random_state=42,
        stratify=df["target"],
    )

    candidates = build_candidate_pipelines()
    results: dict[str, dict] = {}
    best_name = None
    best_pipeline = None
    best_f1 = -1.0

    for name, pipeline in candidates.items():
        pipeline.fit(X_train, y_train)
        preds = pipeline.predict(X_test)
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        }
        results[name] = metrics

        if metrics["f1"] > best_f1:
            best_f1 = metrics["f1"]
            best_name = name
            best_pipeline = pipeline

    # Re-fit the winning pipeline on the full dataset for deployment inference.
    assert best_pipeline is not None and best_name is not None
    best_pipeline.fit(df["text"], df["target"])

    SAVED_MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model_name": best_name,
        "pipeline": best_pipeline,
        "labels": {0: "Legitimate", 1: "Scam"},
    }
    joblib.dump(bundle, MODEL_PATH)

    summary = {
        "selected_model": best_name,
        "dataset_size": int(len(df)),
        "test_size": int(len(X_test)),
        "candidates": results,
    }
    METRICS_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    report = train_and_save()
    print(json.dumps(report, indent=2))
