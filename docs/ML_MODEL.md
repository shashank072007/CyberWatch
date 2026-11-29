# Phishing model and dataset status

## Status

Feature extraction and a reproducible training/inference path are checked in. **No model artifact or evaluation metrics are currently checked in.** The official dataset download failed because DNS/network access was unavailable, and this environment did not have scikit-learn installed. Until training completes, API output is `NOT_CONFIGURED`; no ML prediction is made.

## Planned data source

The training script targets the UCI Machine Learning Repository **Phishing Websites**, dataset 327, DOI [10.24432/C51W2X](https://doi.org/10.24432/C51W2X), licensed CC BY 4.0. UCI documents 11,055 records and 30 integer features, collected mainly from PhishTank, MillerSmiles and search operators. It was donated in 2015, so it is historical and not representative of current phishing by itself. The online model uses only five URL-computable fields: IP-address host, URL length bucket, `@` symbol, hyphen/prefix-suffix and subdomain structure. It excludes content/host fields unavailable without more inspection.

## Reproducible training

1. Download the dataset archive from the official UCI dataset page and retain the license/attribution in the submission.
2. Extract `Training Dataset.arff` into `backend/data/`.
3. Install `backend/requirements.txt` in a supported Python environment.
4. Run `python training/train_phishing_model.py "data/Training Dataset.arff"` from `backend/`.
5. Review generated `artifacts/phishing_metrics.json`; the script compares logistic regression and random forest, calibrates the selected forest using training folds, and evaluates a stratified holdout. It writes metrics, class counts, precision, recall, F1, ROC-AUC, confusion matrix and limitations.
6. Only then install the generated `artifacts/phishing_rf_v1.joblib` with the backend deployment artifact and verify `/analysis/url` emits `PREDICTED`.

The dataset lacks raw domain identifiers, preventing domain-aware or time-aware evaluation. Exact duplicate feature rows are removed, but different sites may share feature vectors. Random holdout scores can overstate generalization. Do not call this production-grade, modern, or independently validated against current campaigns.

## Online feature mapping

The online feature vector is the same five named UCI integer columns. Explanations report active lexical inputs, not page behavior. No redirects, HTML, JavaScript, DNS age or certificate properties are included in the ML vector.
