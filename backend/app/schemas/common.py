from pydantic import BaseModel, ConfigDict


class BaseSchema(BaseModel):
    # extra="forbid" : tout champ inconnu est rejeté (règle du cahier des charges)
    model_config = ConfigDict(extra="forbid")
    schema_version: str = "1.0"


class Source(BaseSchema):
    name: str                  # ex: "crt_sh"
    source_type: str           # ex: "certificate_transparency"
    reference: str | None = None  # ex: l'URL interrogée