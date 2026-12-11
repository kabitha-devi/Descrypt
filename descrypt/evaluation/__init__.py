"""DeScrypt Milestone 6 evaluation harness package."""

from descrypt.evaluation.datasets import (
    DatasetBundle,
    compute_config_hash,
    ensure_test_dataset,
    load_dataset,
    load_external_folder,
)
from descrypt.evaluation.metrics import bootstrap_ci, compute_all_metrics
from descrypt.evaluation.runner import run_evaluation, run_external_evaluation

__all__ = [
    "DatasetBundle",
    "bootstrap_ci",
    "compute_all_metrics",
    "compute_config_hash",
    "ensure_test_dataset",
    "load_dataset",
    "load_external_folder",
    "run_evaluation",
    "run_external_evaluation",
]
