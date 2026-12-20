from typing import Literal
from pydantic import BaseModel, Field, model_validator

Category = Literal['application', 'infrastructure', 'dependency', 'network', 'data', 'identity']

class Evidence(BaseModel):
    path: str
    line_start: int = 1
    line_end: int = 1
    rule: str
    description: str

class Asset(BaseModel):
    id: str
    name: str
    category: Category
    subtype: str
    technologies: list[str] = Field(default_factory=list)
    attributes: dict = Field(default_factory=dict)
    status: Literal['discovered', 'inferred', 'verified'] = 'discovered'
    evidence: list[Evidence] = Field(min_length=1)

class Relationship(BaseModel):
    id: str
    source: str
    target: str
    type: str
    rule: str
    evidence: list[Evidence] = Field(min_length=1)
    status: Literal['discovered', 'inferred', 'verified'] = 'discovered'

class Coverage(BaseModel):
    dimension: Literal['language', 'framework', 'configuration', 'asset_type']
    technology: str
    status: Literal['fully', 'partially', 'not_analyzed']
    files_seen: int = 0
    files_analyzed: int = 0
    scope: str
    limitations: list[str] = Field(default_factory=list)

class FileRecord(BaseModel):
    path: str
    size: int
    status: str
    reason: str = ''

class Observation(BaseModel):
    source: str
    target: str
    type: str
    rule: str
    evidence: Evidence
    supporting_evidence: list[Evidence] = Field(default_factory=list)
    status: Literal['discovered', 'inferred'] = 'discovered'

class TraceStep(BaseModel):
    path: str
    line: int = 1
    kind: Literal['source', 'propagation', 'call', 'sink']
    description: str
    asset: str | None = None

class Finding(BaseModel):
    id: str
    rule: str
    cwe: str
    title: str
    category: Literal['injection', 'configuration', 'access_control', 'cryptography', 'secrets']
    severity: Literal['critical', 'high', 'medium', 'low']
    confidence: Literal['high', 'medium', 'low']
    status: Literal['discovered', 'inferred'] = 'inferred'
    description: str
    remediation: str
    location: Evidence
    trace: list[TraceStep] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    assets: list[str] = Field(default_factory=list)
    exposure: Literal['public', 'authenticated', 'not_traced'] = 'not_traced'
    callers: list[str] = Field(default_factory=list)

class Discovery(BaseModel):
    assets: list[Asset] = Field(default_factory=list)
    observations: list[Observation] = Field(default_factory=list)
    coverage: list[Coverage] = Field(default_factory=list)
    files: list[FileRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

class ScanResult(BaseModel):
    assets: list[Asset]
    relationships: list[Relationship]
    coverage: list[Coverage]
    files: list[FileRecord]
    modules: dict

    @model_validator(mode='after')
    def valid_edges(self):
        ids = {a.id for a in self.assets}
        if any(e.source not in ids or e.target not in ids for e in self.relationships):
            raise ValueError('Relationship references an unknown asset')
        return self
