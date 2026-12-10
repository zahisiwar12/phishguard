"""Site web de détection de phishing  —  lancer avec :  python serveur.py
puis ouvrir http://127.0.0.1:5000 dans le navigateur."""
from pathlib import Path
import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request
from extracteur import extraire

DOSSIER = Path(__file__).parent
app = Flask(__name__)
app.json.sort_keys = False

FICHIER_MODELE = DOSSIER / "pipeline_app.joblib"
if not FICHIER_MODELE.exists():
    raise SystemExit("pipeline_app.joblib introuvable : lance d'abord  python entrainer_app.py")
modele = joblib.load(FICHIER_MODELE)

# Performances mesurées sur le jeu de test (affichées sur la page)
PERFORMANCES = {"accuracy": 99.68, "f1": 99.72, "recall_phishing": 99.40, "roc_auc": 0.9987}


@app.get("/")
def accueil():
    return render_template("index.html", perf=PERFORMANCES)


@app.post("/api/analyser")
def analyser():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url:
        return jsonify(erreur="Saisis une URL."), 400
    if len(url) > 2000:
        return jsonify(erreur="URL trop longue."), 400
    carac = extraire(url)
    p_legit = float(modele.predict_proba(pd.DataFrame([carac]))[0, 1])
    return jsonify(
        verdict="legitime" if p_legit >= 0.5 else "phishing",
        risque=round(1 - p_legit, 4),
        confiance=round(max(p_legit, 1 - p_legit), 4),
        caracteristiques={k: (v if isinstance(v, str) else float(v)) for k, v in carac.items()},
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
