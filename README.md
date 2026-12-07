[README_PhishGuard_AI.md](https://github.com/user-attachments/files/35980295/README_PhishGuard_AI.md)
# PhishGuard AI: Explainable Machine Learning-Based Phishing Website Detection

**Project type:** Individual MSc/BSc research project (7005SCN)  
**Research focus:** Phishing website classification using supervised machine learning and Explainable AI (XAI)  
**Primary implementation:** Python, Jupyter Notebook, scikit-learn, XGBoost and SHAP  
**Web application:** Flask-based application described in the supplied project documentation  
**Main research notebook:** `MadhanDissertation_al_1909.ipynb`

---

## 1. Project overview

PhishGuard AI is a research implementation for classifying websites as **legitimate** or **phishing** using numerical characteristics extracted from URLs, domain information and webpage structure. It compares four supervised learning algorithms and uses SHAP (SHapley Additive exPlanations) to help interpret model predictions.

The research notebook performs the complete experimental workflow:

1. Loads and inspects the phishing website dataset.
2. Checks missing values, duplicate URLs and zero-variance features.
3. Performs exploratory data analysis (EDA).
4. Removes duplicate URL records and constant features.
5. Encodes the target class and prepares the numerical feature matrix.
6. Splits the data into stratified training and test sets.
7. Trains and evaluates four classification algorithms.
8. Tunes XGBoost using stratified five-fold cross-validation.
9. Compares model performance and calculates permutation feature importance.
10. Uses SHAP to produce global and individual explanations.
11. Exports the selected model, feature configuration and research results for use by the application.

### 1.1 Research aim

To develop and evaluate machine learning methods for detecting phishing websites and investigate how Explainable AI can make model predictions more interpretable.

### 1.2 Research objectives

- Prepare and analyse the Mendeley Web Page Phishing Detection dataset used in the notebook.
- Compare Logistic Regression, Decision Tree, Random Forest and XGBoost.
- Evaluate the models using accuracy, precision, recall, F1-score and ROC-AUC.
- Select a model using the measured test-set performance.
- Apply permutation importance and SHAP to examine influential features.
- Export the trained model and feature metadata for application integration.

---

## 2. Dataset and preprocessing

### 2.1 Dataset

The notebook expects the CSV file:

```text
dataset_B_05_2020.csv
```

The dataset loaded in the recorded notebook run contained **11,430 rows and 89 columns**. It included a URL field, numerical website characteristics and the target field `status`.

The target classes were balanced in the original dataset:

| Class | Records | Share |
|---|---:|---:|
| Legitimate | 5,715 | 50% |
| Phishing | 5,715 | 50% |
| **Total** | **11,430** | **100%** |

The notebook reports no missing values.

### 2.2 Cleaning and feature preparation

The notebook identified and removed:

- One duplicate URL record.
- Six constant numerical features: `nb_or`, `ratio_nullHyperlinks`, `ratio_intRedirection`, `ratio_intErrors`, `submit_email` and `sfh`.

After cleaning, the recorded dataset contained **11,429 rows and 83 columns**. The URL and target columns were then separated from the model inputs, leaving **81 numerical input features**.

Target encoding:

| Original label | Encoded value |
|---|---:|
| `legitimate` | 0 |
| `phishing` | 1 |

The raw URL is retained in the cleaned research data for identification and application lookup purposes, but it is excluded from the model feature matrix.

### 2.3 Train-test split

The notebook uses an 80:20 stratified split with `RANDOM_STATE = 42`.

| Partition | Legitimate | Phishing | Total |
|---|---:|---:|---:|
| Training (80%) | 4,572 | 4,571 | 9,143 |
| Testing (20%) | 1,143 | 1,143 | 2,286 |
| **Total** | **5,715** | **5,714** | **11,429** |

The small difference in the final class totals is due to the removal of the duplicate URL record.

---

## 3. Machine learning methods and results

The notebook trains and evaluates the following algorithms:

- **Logistic Regression:** implemented in a pipeline with `StandardScaler`.
- **Decision Tree:** Gini criterion.
- **Random Forest:** 200 trees.
- **XGBoost:** tuned using `GridSearchCV`, five-fold `StratifiedKFold` and F1-score as the search metric.

### 3.1 Recorded test-set results

The following figures are taken from the notebook's benchmark output. Values are shown as percentages.

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| XGBoost (tuned) | 96.11% | 95.67% | 96.59% | 96.13% | 99.27% |
| Random Forest | 96.02% | 95.82% | 96.24% | 96.03% | 99.23% |
| Logistic Regression | 93.74% | 94.09% | 93.35% | 93.72% | 98.03% |
| Decision Tree | 93.53% | 93.91% | 93.09% | 93.50% | 93.53% |

XGBoost was selected by the notebook's ranking procedure, which sorts by F1-score, recall and ROC-AUC. Its recorded tuned parameters were:

```text
n_estimators       = 200
max_depth          = 7
learning_rate      = 0.05
subsample          = 0.8
colsample_bytree   = 0.8
```

The five-fold grid-search cross-validation F1-score recorded for the selected XGBoost estimator was **0.9705**. This cross-validation score and the held-out test score are different measurements and should not be treated as interchangeable.

**Important:** The notebook output provides the aggregate metric table. It does not provide a verified false-negative count for every model in the captured output; this README therefore does not report the false-negative counts from the earlier draft.

### 3.2 Feature importance and explainability

The notebook calculates permutation feature importance on the held-out test set using F1-score and ten repeats. It also creates:

- A global SHAP feature-importance bar plot.
- A SHAP beeswarm summary plot.
- An individual SHAP waterfall explanation.

The SHAP explainer is model-agnostic and estimates each feature's contribution to the selected model's predicted phishing probability. The notebook samples up to 50 training records for the background data and up to 30 test records for explanation.

---

## 4. Repository structure

The notebook confirms the research workflow and the names of the exported research artefacts. The supplied application description additionally identifies a Flask application with feature extraction, prediction, risk assessment and SHAP explanation modules.

Use meaningful names and keep the research notebook, application source, configuration, model and data outputs clearly separated. The following is a **recommended organisation**; confirm the actual repository contents before treating every listed application module as present.

```text
PHISHGUARD-AI/
│
├── MadhanDissertation_al_1909.ipynb
│
├── app.py                         # Flask application entry point (if included)
├── requirements.txt               # Python dependencies for notebook and app
│
├── config/
│   └── phishguard_feature_config.json
│
├── models/
│   ├── phishguard_best_model.pkl
│   ├── logistic_regression.pkl
│   ├── decision_tree.pkl
│   ├── random_forest.pkl
│   └── xgboost.pkl
│
├── data/
│   └── dataset_B_05_2020.csv      # Research dataset; keep out of public Git if restricted
│
├── feature_extraction/             # Application feature extraction modules, if included
├── explainability/                 # SHAP application integration, if included
├── services/                       # Prediction and risk assessment modules, if included
│
├── templates/                      # Flask/Jinja HTML templates, if included
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── tests/                           # Automated tests, if implemented
│
├── PhishGuard_Research_Outputs/     # Exported research artefacts
│   ├── model_comparison_results.csv
│   ├── feature_importance_results.csv
│   ├── model_predictions.csv
│   ├── cleaned_phishing_dataset.csv
│   └── shap_values.npy
│
├── .gitignore
└── README.md
```

The notebook itself exports `phishguard_best_model.pkl`, `phishguard_feature_config.json`, the four individual model files, research CSV files and `shap_values.npy`. In the notebook these files are initially written to the current working directory and then copied into `PhishGuard_Research_Outputs/` before the ZIP archive is created.

---

## 5. Software requirements and dependencies

### 5.1 Software

- Python 3.10 or later is recommended.
- Jupyter Notebook or JupyterLab to run the research notebook.
- Google Colab can also be used; the notebook includes a Colab dataset-upload fallback.
- A modern web browser for the Flask interface, if the application source is included.
- Git is optional for version control.

The notebook's import statements show that the research workflow uses the following Python packages:

| Package | Purpose |
|---|---|
| `numpy` | Numerical arrays and random seed control |
| `pandas` | Dataset loading, cleaning and analysis |
| `matplotlib` | Research plots |
| `seaborn` | Statistical visualisation |
| `scikit-learn` | Preprocessing, splitting, classifiers and evaluation |
| `xgboost` | Gradient-boosted classification |
| `shap` | Explainable AI analysis |
| `joblib` | Saving and loading trained model artefacts |

The Flask application described in the project documentation may additionally require Flask and the libraries used by its URL/domain/HTML feature-extraction modules (for example, BeautifulSoup and domain parsing libraries). The exact application dependency versions must be taken from the application's actual `requirements.txt`; they cannot be established from the research notebook alone.

### 5.2 Install the research dependencies

Create and activate a virtual environment from the repository root.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Install the notebook packages:

```bash
pip install numpy pandas matplotlib seaborn scikit-learn xgboost shap joblib jupyter
```

If the repository includes a maintained `requirements.txt`, use it as the authoritative dependency list:

```bash
pip install -r requirements.txt
```

For reproducible experiments, record the Python and package versions used in the final environment. The notebook sets `RANDOM_STATE = 42`, but reproducibility can also depend on library versions and execution environment.

---

## 6. Installation, configuration and running

### 6.1 Obtain the dataset

Place `dataset_B_05_2020.csv` in the notebook's working directory. In Google Colab, run the dataset-upload cell and select the CSV when prompted.

The notebook checks for `dataset_B_05_2020.csv` and includes a fallback for `dataset_B_05_2020(2).csv`. If using a different filename, update the dataset-loading cell accordingly.

### 6.2 Run the research notebook

From the repository root:

```bash
jupyter notebook MadhanDissertation_al_1909.ipynb
```

Alternatively, open the notebook in JupyterLab or upload it to Google Colab. Execute the cells in order, starting with package installation and imports, then dataset loading, preprocessing, model training, evaluation, SHAP analysis and export.

The notebook's first installation cell explicitly installs `xgboost` and `shap`; the other imported packages must also be available in the environment.

### 6.3 Generated model and configuration files

On successful completion, the notebook writes the following artefacts to its current working directory:

| File | Description |
|---|---|
| `phishguard_best_model.pkl` | Selected best-performing estimator (XGBoost in the recorded run) |
| `phishguard_feature_config.json` | Feature names, target mapping, selected model and random state |
| `logistic_regression.pkl` | Trained Logistic Regression model |
| `decision_tree.pkl` | Trained Decision Tree model |
| `random_forest.pkl` | Trained Random Forest model |
| `xgboost.pkl` | Trained tuned XGBoost model |
| `model_comparison_results.csv` | Comparative model metrics |
| `feature_importance_results.csv` | Permutation feature importance results |
| `model_predictions.csv` | Test-set actual labels, predictions and probabilities |
| `cleaned_phishing_dataset.csv` | Cleaned dataset |
| `shap_values.npy` | SHAP values calculated for the sampled test records |

The notebook then copies the listed artefacts into `PhishGuard_Research_Outputs/` and creates `PhishGuard_Research_Outputs.zip`.

### 6.4 Running the Flask application

The supplied project description identifies `app.py` as the Flask entry point. If the Flask application files are present in the repository, install the application's dependencies and run:

```bash
python app.py
```

Then open the local address printed by Flask in the terminal (commonly `http://127.0.0.1:5000` when configured with Flask's default development port).

Before starting the application, check that:

- The trained model file is located at the path expected by the application.
- The feature configuration file is located at the path expected by the application.
- The application's feature extraction produces the same 81 features in exactly the same order as the model's training feature matrix.
- Any required API keys or environment variables are configured without committing secrets to source control.

The notebook exports the configuration as `phishguard_feature_config.json` in the working directory. If the application expects `config/feature_config.json`, copy or configure the path deliberately; do not assume these filenames or locations are automatically interchangeable.

**Application verification note:** The notebook was supplied for this README update, but the Flask application source files were not included in the materials available for inspection. Therefore, the exact Flask routes, UI workflow, application-specific dependency versions, configuration keys and test commands could not be independently verified here.

---

## 7. Testing and verification

### 7.1 Research notebook checks

After running the notebook, verify the following expected outputs from the recorded experiment:

- Dataset initially loads with 11,430 rows and 89 columns.
- No missing values are reported.
- One duplicate URL is removed.
- Six constant features are removed.
- The cleaned dataset has 11,429 rows and 83 columns.
- The model feature matrix contains 11,429 samples and 81 features.
- The stratified split contains 9,143 training samples and 2,286 test samples.
- Four classifiers are trained and evaluated.
- XGBoost is selected by the notebook's F1-score, recall and ROC-AUC ranking.
- The model, configuration and research output files are generated.

### 7.2 Application checks

If the Flask application and test suite are present, run the tests documented by that application. At minimum, verify:

1. The application starts without import or model-loading errors.
2. The model and feature configuration load successfully.
3. A valid URL can be submitted and returns a result.
4. Invalid or malformed input is handled safely.
5. The feature vector contains all 81 expected features in the correct order.
6. Prediction labels and probabilities are returned in the expected format.
7. SHAP explanation generation handles supported inputs and reports errors gracefully.

Do not claim that automated tests pass unless they have actually been executed. No application test results were available in the supplied notebook.

### 7.3 Example research input

The notebook's dataset contains URL examples, but the README does not reproduce a live test URL. For notebook testing, use the supplied dataset records and their `status` labels. Do not assume a URL appearing in the historical dataset is currently safe or malicious.

---

## 8. Application security and responsible use

The supplied application description states that the Flask prototype is designed to analyse submitted URLs and retrieve webpage information defensively. The following safeguards were described in that documentation; they should be checked against the actual application source before being represented as verified implementation controls:

- Block requests to loopback, private and link-local IP address ranges.
- Prevent access to cloud metadata endpoints.
- Apply bounded network request timeouts and response-size limits.
- Parse retrieved HTML as passive content; do not execute downloaded JavaScript.
- Do not submit credentials or interact with website form handlers.

A URL classifier is not a substitute for browser security controls, endpoint protection, threat intelligence or professional incident response. A model prediction is a statistical estimate based on learned patterns, not definitive proof that a website is malicious or legitimate.

Use the prototype only for lawful, authorised security research. Do not submit credentials or sensitive personal information to websites as part of testing.

---

## 9. Known limitations

- **Dataset coverage:** Model performance depends on the dataset's collection period, source, labels and feature definitions. New phishing techniques and distribution changes may reduce performance on unseen websites.
- **Feature availability:** Some website and domain indicators may be unavailable, blocked or change over time. An application extractor must handle unavailable values consistently with the training pipeline.
- **Training/application parity:** The application must reproduce the exact 81-feature schema and ordering used during training. A mismatch can invalidate predictions or cause runtime errors.
- **Evaluation scope:** The reported results are from one stratified 80:20 holdout split. They do not by themselves establish performance on every population, time period or live deployment environment.
- **SHAP sampling:** The notebook uses a sampled background and sampled test observations to make explanation computation manageable. Explanations are therefore generated for the selected sample, not every possible website.
- **Live website access:** Network restrictions, redirects, DNS failures, TLS errors, bot protection and unavailable pages may prevent feature collection.
- **Application verification:** The Flask application source was not included with the notebook supplied for this update, so its implementation, runtime behaviour and automated tests remain to be checked against the actual repository.

---

## 10. Third-party resources and licensing

### Dataset

The notebook uses `dataset_B_05_2020.csv`, identified in the project as the Mendeley Web Page Phishing Detection dataset. Check the dataset's original record for its current licence, attribution requirements, permitted redistribution and citation details. Do not assume that permission to download a dataset also permits redistribution inside a public Git repository.

### Python libraries

The project relies on third-party open-source libraries, including NumPy, pandas, Matplotlib, Seaborn, scikit-learn, XGBoost, SHAP and joblib. The Flask application may use additional packages. Each package is subject to its own licence and notices. Consult the installed package metadata and official project documentation before redistributing the software.

### Model and research outputs

The `.pkl` model files and generated CSV/NumPy outputs are derived project artefacts. Their redistribution should follow the dataset's terms and the licences of any source material used to create them. Do not load pickle files from untrusted sources: deserialising untrusted pickle files can execute arbitrary code.

### Attribution

Include the dataset citation and relevant software citations in the dissertation and repository documentation in the format required by the institution. The exact dataset citation and licence should be copied from the authoritative dataset record rather than guessed.

---

## 11. Reproducibility checklist

Before submitting or publishing the repository:

- [ ] Include the notebook and ensure it runs from top to bottom.
- [ ] Include a clear `requirements.txt` with tested package versions.
- [ ] Document where to obtain the dataset and its licence.
- [ ] Confirm whether the dataset may be redistributed; exclude it if not.
- [ ] Include the model and feature configuration if permitted and required by the application.
- [ ] Ensure the application uses the same 81 feature names and ordering as the trained model.
- [ ] Add and run application tests; document the actual results.
- [ ] Add `.gitignore` entries for `.venv/`, `__pycache__/`, notebook checkpoints, secrets and temporary files.
- [ ] Do not commit API keys, credentials, private URLs or other sensitive information.
- [ ] Verify the repository tree and update this README if filenames or modules differ.

---

## 12. Academic project disclaimer

PhishGuard AI is an academic research prototype developed to investigate machine learning-based phishing website detection and explainability. Its outputs should be interpreted as model-generated estimates and not as a guarantee of website safety. The project authors accept no responsibility for decisions made solely on the basis of the prototype's predictions.
