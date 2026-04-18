import os
import pickle
from io import StringIO

import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

from utils import FEATURE_COLUMNS, extract_features

DATA_SOURCES = [
    "malicious_phish.csv",
    "https://raw.githubusercontent.com/mango-cat/ECS171-Project/main/malicious_phish.csv",
]


def _try_load_csv(source: str) -> pd.DataFrame | None:
    try:
        if source.startswith("http"):
            response = requests.get(source, timeout=25)
            response.raise_for_status()
            return pd.read_csv(StringIO(response.text))
        if os.path.isfile(source):
            return pd.read_csv(source)
    except Exception:
        return None
    return None


MAX_TRAINING_ROWS = 25_000


def load_dataset() -> pd.DataFrame:
    for source in DATA_SOURCES:
        print(f"Trying data source: {source!r} …", flush=True)
        df = _try_load_csv(source)
        if df is not None and len(df) > 50:
            if len(df) > MAX_TRAINING_ROWS:
                df = df.head(MAX_TRAINING_ROWS).copy()
            print(f"Loaded dataset from: {source} ({len(df)} rows)", flush=True)
            return df
    print("Remote/local CSV unavailable — generating synthetic training data.", flush=True)
    return generate_synthetic_dataset()


def generate_synthetic_dataset(n_samples: int = 4000) -> pd.DataFrame:
    """
    Deterministic fallback so training always succeeds offline.
    Labels are heuristic; for best accuracy, use a real phishing corpus when online.
    """
    rng = np.random.default_rng(42)
    legit_templates = [
        "https://www.google.com/search?q={q}",
        "https://github.com/{u}/{r}",
        "https://stackoverflow.com/questions/{id}/title",
        "https://en.wikipedia.org/wiki/{t}",
        "https://www.amazon.com/dp/{id}",
        "https://www.microsoft.com/en-us/{p}",
        "https://developer.mozilla.org/en-US/docs/{p}",
        "https://news.ycombinator.com/item?id={id}",
        "https://www.reddit.com/r/{sub}/comments/{id}/x",
        "https://pypi.org/project/{pkg}/",
    ]
    phish_templates = [
        "https://paypa1-secure-verify.tk/login?session={id}",
        "https://www.amazon-security-{id}.ml/signin?ref=verify",
        "https://login.microsoftonline.com.evil-{id}.xyz/oauth",
        "https://secure-chase-bank-{id}.cf/onlinebanking/verify",
        "https://apple-id-{id}.ga/account/locked?confirm",
        "https://netflix-billing-update-{id}.gq/login",
        "https://faceb00k-login-{id}.tk/signin.php?next=",
        "https://www.paypal.com.{id}.hop.clickbank.net/secure",
        "https://bit.ly/{id}?redirect=https%3A%2F%2Fevil.com",
        "https://192.168.{a}.{b}/login/fakebank",
        "https://xn--pple-43d.com/{id}/signin",
        "https://secure-login.paypal.com.{id}.malicious.com/path",
        "https://google.com.login-{id}.verify-account.tk/auth",
        "https://bankofamerica.secure-{id}.surf/confirm/identity",
    ]
    urls: list[str] = []
    labels: list[int] = []
    half = n_samples // 2
    for i in range(half):
        t = legit_templates[i % len(legit_templates)]
        urls.append(
            t.format(
                q=rng.integers(1, 99999),
                u="user",
                r="repo",
                id=rng.integers(10000, 9999999),
                t="Article",
                sub="python",
                pkg="requests",
                p="learn",
            )
        )
        labels.append(0)
    for i in range(half, n_samples):
        t = phish_templates[i % len(phish_templates)]
        urls.append(
            t.format(
                id=rng.integers(1000, 999999),
                a=rng.integers(1, 200),
                b=rng.integers(1, 200),
            )
        )
        labels.append(1)
    idx = rng.permutation(len(urls))
    return pd.DataFrame({"url": [urls[i] for i in idx], "label": [labels[i] for i in idx]})


def map_label(raw_label) -> int:
    """
    malicious_phish.csv `type`: benign | defacement | phishing | malware — treat only `benign` as 0.
    Other schemas: safe, legitimate, 0 → 0.
    """
    value = str(raw_label).strip().lower()
    if value in {"benign", "safe", "legitimate", "good", "0"}:
        return 0
    return 1


def prepare_training_frame(df: pd.DataFrame) -> pd.DataFrame:
    possible_url_cols = ["url", "URL", "domain", "link", "website"]
    possible_label_cols = ["type", "label", "status", "class", "result"]

    url_col = next((c for c in possible_url_cols if c in df.columns), None)
    label_col = next((c for c in possible_label_cols if c in df.columns), None)

    if url_col is None:
        raise ValueError(f"Dataset must contain a URL column. Found: {list(df.columns)}")
    if label_col is None:
        if "label" in df.columns:
            label_col = "label"
        else:
            raise ValueError(f"Dataset must contain a label column. Found: {list(df.columns)}")

    working = df[[url_col, label_col]].dropna().copy()
    working.columns = ["url", "raw_label"]
    working["label"] = working["raw_label"].apply(map_label).astype(int)

    print("Extracting lexical / structural features (this can take a minute)…", flush=True)
    engineered = working["url"].apply(lambda x: pd.Series(extract_features(x)[1]))
    training_df = pd.concat([engineered[FEATURE_COLUMNS], working["label"]], axis=1)
    return training_df


def train():
    raw_df = load_dataset()
    train_df = prepare_training_frame(raw_df)

    X = train_df[FEATURE_COLUMNS]
    y = train_df["label"]
    if len(np.unique(y)) < 2:
        raise RuntimeError("Training data has only one class — check labels.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    model = GradientBoostingClassifier(random_state=42, max_depth=5, n_estimators=150)
    print("Training gradient boosting model…", flush=True)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, digits=4))

    artifact = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
    }
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "classifier.pkl")
    with open(out_path, "wb") as file:
        pickle.dump(artifact, file)
    print(f"\nSaved model artifact: {out_path}")


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    train()
