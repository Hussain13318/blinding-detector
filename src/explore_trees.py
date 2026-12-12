import sys
from pathlib import Path

from sklearn.tree import export_text


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import train_model
from features import build_features, feature_columns
from parser import load_logs


def _root_question(tree, names):
    root_feature = tree.tree_.feature[0]
    if root_feature < 0:
        return "makes no split"
    return names[root_feature]


def main():
    training_file = ROOT / "data" / "raw" / "normal_train.csv"
    events = load_logs(training_file)
    features = build_features(events, window_minutes=1)
    model = train_model(features)

    trees = model.estimators_
    feature_names = feature_columns()
    first_tree = trees[0]
    comparison_tree = trees[49]

    print(f"Total trees: {len(trees)}")
    print(f"First tree object type: {type(first_tree).__name__}")

    print("\nTree 1 splitting questions:")
    print(
        export_text(
            first_tree,
            feature_names=feature_names,
            max_depth=first_tree.tree_.max_depth,
            decimals=3,
        )
    )

    print("\nTree 50 splitting questions:")
    print(
        export_text(
            comparison_tree,
            feature_names=feature_names,
            max_depth=comparison_tree.tree_.max_depth,
            decimals=3,
        )
    )

    first_question = _root_question(first_tree, feature_names)
    comparison_question = _root_question(comparison_tree, feature_names)
    print(
        "\nSummary: tree 1 splits first on "
        f"{first_question}, while tree 50 splits first on {comparison_question}."
    )


if __name__ == "__main__":
    main()
