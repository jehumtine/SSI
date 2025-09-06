from typing import Dict, List, Optional
from pydantic import BaseModel

class AttributeProof(BaseModel):
    value: str
    salt: str
    commitment: str
    merkle_proof: Optional[Dict[str, List[str]]] = None

class SelectiveDisclosure(BaseModel):
    document_id: str
    disclosed_attributes: Dict[str, AttributeProof]
    merkle_root: str
    timestamp: int
    metadata: Optional[Dict] = None

class DisclosureVerification(BaseModel):
    is_valid: bool
    verified_attributes: Dict[str, str]
    merkle_root: str
    errors: Optional[List[str]] = None