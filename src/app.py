"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from pathlib import Path

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")
bearer_scheme = HTTPBearer(auto_error=False)
AUTH_TOKEN_TTL_SECONDS = 30 * 60
_DUMMY_PASSWORD = secrets.token_urlsafe(32)
_active_tokens: dict[str, tuple[str, float]] = {}

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@dataclass(frozen=True)
class Advisor:
    username: str
    password: str
    activities: frozenset[str]


def load_advisors() -> dict[str, Advisor]:
    configured_advisors = os.environ.get("ADVISORS_JSON")
    if not configured_advisors:
        return {}

    try:
        data = json.loads(configured_advisors)
    except json.JSONDecodeError as error:
        raise RuntimeError("ADVISORS_JSON must contain valid JSON") from error

    if not isinstance(data, dict):
        raise RuntimeError("ADVISORS_JSON must be a JSON object")

    advisors = {}
    for username, details in data.items():
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(details, dict)
            or not isinstance(details.get("password"), str)
            or not details["password"]
            or not isinstance(details.get("activities"), list)
            or not details["activities"]
            or any(not isinstance(name, str) or name not in activities for name in details["activities"])
        ):
            raise RuntimeError(
                "Each ADVISORS_JSON entry must have a password and at least one existing activity name"
            )
        advisors[username] = Advisor(
            username=username,
            password=details["password"],
            activities=frozenset(details["activities"]),
        )
    return advisors


advisors = load_advisors()


class LoginRequest(BaseModel):
    username: str
    password: str


def get_current_advisor(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> Advisor:
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Advisor authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    session = _active_tokens.get(credentials.credentials)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired advisor token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username, expires_at = session
    if expires_at <= time.monotonic():
        del _active_tokens[credentials.credentials]
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired advisor token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    advisor = advisors.get(username)
    if advisor is None:
        del _active_tokens[credentials.credentials]
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired advisor token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return advisor


def require_activity_assignment(advisor: Advisor, activity_name: str) -> None:
    if activity_name not in advisor.activities:
        raise HTTPException(
            status_code=403,
            detail="Advisor is not assigned to this activity",
        )


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.post("/auth/login")
def login(credentials: LoginRequest):
    if not advisors:
        raise HTTPException(status_code=503, detail="Advisor login is not configured")

    advisor = advisors.get(credentials.username)
    expected_password = advisor.password if advisor else _DUMMY_PASSWORD
    if not hmac.compare_digest(
        credentials.password.encode("utf-8"),
        expected_password.encode("utf-8"),
    ):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = secrets.token_urlsafe(32)
    _active_tokens[token] = (
        advisor.username,
        time.monotonic() + AUTH_TOKEN_TTL_SECONDS,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": AUTH_TOKEN_TTL_SECONDS,
        "activities": sorted(advisor.activities),
    }


@app.post("/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Advisor authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    get_current_advisor(credentials)
    _active_tokens.pop(credentials.credentials, None)
    return {"message": "Signed out"}


@app.get("/activities")
def get_activities():
    return activities


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(
    activity_name: str,
    email: str,
    advisor: Advisor = Depends(get_current_advisor),
):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    require_activity_assignment(advisor, activity_name)

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str,
    email: str,
    advisor: Advisor = Depends(get_current_advisor),
):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    require_activity_assignment(advisor, activity_name)

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
