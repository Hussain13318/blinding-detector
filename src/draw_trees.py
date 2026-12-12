import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
from sklearn.tree import plot_tree


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import train_model
from features import build_features, feature_columns
from parser import load_logs


def _save_tree(tree, tree_number, feature_names):
    figure, axis = plt.subplots(figsize=(20, 12))
    plot_tree(
        tree,
        feature_names=feature_names,
        max_depth=3,
        filled=True,
        rounded=True,
        fontsize=9,
        ax=axis,
    )
    axis.set_title(f"Isolation Forest Tree {tree_number} (first 3 levels)")
    figure.tight_layout()
    output_path = ROOT / "reports" / f"tree_{tree_number}.png"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output_path, dpi=150, bbox_inches="tight")
    plt.close(figure)
    return output_path


def main():
    training_file = ROOT / "data" / "raw" / "normal_train.csv"
    events = load_logs(training_file)
    features = build_features(events, window_minutes=1)
    model = train_model(features)
    names = feature_columns()

    for tree_number in (1, 50):
        tree = model.estimators_[tree_number - 1]
        print(_save_tree(tree, tree_number, names))


if __name__ == "__main__":
    main()
