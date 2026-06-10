import os

import joblib
from celery import shared_task
from sklearn.linear_model import SGDClassifier

from config.database import db_graph, settings


class ProductionMLManager:
    def __init__(self):
        model_dir = os.path.dirname(settings.MODEL_STORAGE_PATH)
        if model_dir:
            os.makedirs(model_dir, exist_ok=True)
        self.model_path = settings.MODEL_STORAGE_PATH
        self.model = self._load_or_initialize()

    def _load_or_initialize(self):
        if os.path.exists(self.model_path):
            return joblib.load(self.model_path)
        model = SGDClassifier(loss="log_loss", penalty="l2", alpha=0.0001, random_state=42)
        model.partial_fit([[0.0, 0.0, 0.0]], [0], classes=[0, 1])
        joblib.dump(model, self.model_path)
        return model

    def retrain_incremental(self, feature_vector, true_label):
        self.model.partial_fit([feature_vector], [true_label])
        joblib.dump(self.model, self.model_path)


ml_manager = ProductionMLManager()


@shared_task(name="services.ml_engine.process_human_feedback")
def process_human_feedback(feature_vector, user_validated_label, link_source, link_target):
    ml_manager.retrain_incremental(feature_vector, user_validated_label)

    if user_validated_label == 1 and db_graph is not None:
        query = """
        MATCH (a {value: $source}), (b {value: $target})
        MERGE (a)-[r:CONFIRMED_LINK {source: 'AI_RESOLUTION_FEEDBACK'}]->(b)
        RETURN count(r) as links
        """
        with db_graph.get_session() as session:
            session.run(query, source=link_source, target=link_target)

    return {"status": "Model adapted, Knowledge Graph updated."}

