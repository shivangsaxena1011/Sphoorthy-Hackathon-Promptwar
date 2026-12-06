from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.models import Incident, IncidentAction, User
from app.core.security import get_current_user

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

PLAYBOOKS = {
    "clicked_link": [
        "Disconnect from the network if you downloaded any file.",
        "Do not enter any credentials or personal details on the opened page.",
        "Run a full antivirus/anti-malware scan on your device.",
        "Change passwords for any accounts that may have been exposed.",
    ],
    "shared_otp": [
        "Immediately contact your bank or financial institution to freeze the account/card.",
        "Call 1930 (India National Cyber Crime Helpline) or report at cybercrime.gov.in.",
        "Change your banking PIN, UPI PIN, and internet banking password.",
    ],
    "transferred_money": [
        "Call your bank's fraud helpline immediately to request a transaction freeze/chargeback.",
        "Report the financial fraud immediately at cybercrime.gov.in or call 1930.",
        "Preserve all transaction IDs, screenshots, and chat logs as evidence.",
    ],
    "uploaded_id": [
        "Place a fraud alert or credit freeze where applicable.",
        "Monitor bank statements and credit reports for unauthorized accounts.",
        "File a complaint at cybercrime.gov.in with details of the impersonating entity.",
    ],
    "installed_app": [
        "Uninstall the suspicious application immediately and revoke accessibility/admin permissions.",
        "Put the device in Airplane Mode while securing financial accounts from another trusted device.",
        "Reset banking passwords and monitor for unauthorized SMS/OTP forwarding.",
    ],
}


class CreateIncidentRequest(BaseModel):
    incident_type: str = Field(pattern="^(clicked_link|shared_otp|transferred_money|uploaded_id|installed_app)$")
    notes: str | None = Field(default=None, max_length=1000)


@router.get("/playbooks")
def get_playbooks():
    return {"playbooks": PLAYBOOKS}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: CreateIncidentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = Incident(user_id=current_user.id, incident_type=payload.incident_type, notes=payload.notes)
    db.add(inc)
    db.flush()
    for step in PLAYBOOKS[payload.incident_type]:
        db.add(IncidentAction(incident_id=inc.id, step_title=step, completed=False))
    db.commit()
    db.refresh(inc)
    return {
        "id": inc.id,
        "incident_type": inc.incident_type,
        "status": inc.status,
        "actions": [{"id": a.id, "step_title": a.step_title, "completed": a.completed} for a in inc.actions],
    }


@router.post("/{incident_id}/actions/{action_id}/toggle")
def toggle_action(
    incident_id: str,
    action_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    inc = db.query(Incident).filter(Incident.id == incident_id, Incident.user_id == current_user.id).first()
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    action = db.query(IncidentAction).filter(IncidentAction.id == action_id, IncidentAction.incident_id == inc.id).first()
    if not action:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Action not found")
    action.completed = not action.completed
    action.completed_at = datetime.now(timezone.utc) if action.completed else None
    db.commit()
    return {"id": action.id, "completed": action.completed}
