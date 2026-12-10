"""Cree pipeline_app.joblib et requirements.txt.   Lancer :  python entrainer_app.py"""
from importlib.metadata import version
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, f1_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

from extracteur import extraire

DOSSIER = Path(__file__).parent
donnees = pd.read_csv(DOSSIER / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
donnees = donnees.drop_duplicates("URL")

X = pd.DataFrame([extraire(u) for u in donnees["URL"]])
y = donnees["label"]          # 1 = legitime, 0 = phishing
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=0)

encodeur = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1,
                          min_frequency=50)
pipeline = Pipeline([
    ("prep", ColumnTransformer([("tld", encodeur, ["TLD"])], remainder="passthrough")),
    ("modele", HistGradientBoostingClassifier(random_state=0)),
])
pipeline.fit(X_train, y_train)

pred = pipeline.predict(X_test)
proba = pipeline.predict_proba(X_test)[:, 1]
print("PERFORMANCES = {"
      f'"accuracy": {100 * accuracy_score(y_test, pred):.2f}, '
      f'"f1": {100 * f1_score(y_test, pred):.2f}, '
      f'"recall_phishing": {100 * recall_score(y_test, pred, pos_label=0):.2f}, '
      f'"roc_auc": {roc_auc_score(y_test, proba):.4f}' "}")

joblib.dump(pipeline, DOSSIER / "pipeline_app.joblib", compress=3)
paquets = ["flask", "pandas", "scikit-learn", "joblib", "numpy"]
(DOSSIER / "requirements.txt").write_text(
    "".join(f"{p}=={version(p)}\n" for p in paquets), encoding="utf-8")
print("OK : pipeline_app.joblib et requirements.txt crees")