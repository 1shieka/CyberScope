from cyberscope.analysis.discovery import ident
from cyberscope.models import Relationship


def map_relationships(discovery):
    ids = {asset.id for asset in discovery.assets}
    result = {}
    for observation in discovery.observations:
        if observation.source not in ids or observation.target not in ids:
            continue
        key = ident(observation.source, observation.target, observation.type, observation.rule)
        if key not in result:
            result[key] = Relationship(id=key, source=observation.source, target=observation.target, type=observation.type, rule=observation.rule, evidence=[observation.evidence], status=observation.status)
        for evidence in [observation.evidence, *observation.supporting_evidence]:
            if evidence not in result[key].evidence:
                result[key].evidence.append(evidence)
    return list(result.values())
