# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Advisor sign-in and activity-scoped registration management

## Getting Started

1. Configure advisor accounts with the `ADVISORS_JSON` environment variable. Each account lists the activities it can manage:

   ```
   export ADVISORS_JSON='{"advisor1":{"password":"use-a-strong-secret","activities":["Chess Club","Art Club"]}}'
   ```

   Keep advisor passwords in your environment or deployment secret manager; do not commit them.

2. Install the dependencies:

   ```
   pip install -r requirements.txt
   ```

3. Run the application:

   ```
   uvicorn app:app --app-dir src --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description |
| ------ | ----------------------------------------------------------------- | ----------- |
| POST   | `/auth/login`                                                     | Exchange configured advisor credentials for a bearer token |
| POST   | `/auth/logout`                                                    | Revoke the current advisor token |
| GET    | `/activities`                                                     | Public list of activities and participants |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up a student (advisor bearer token required) |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (advisor bearer token required) |

Advisor tokens expire after 30 minutes and are invalidated when the server restarts. Advisors can only manage activities assigned to them in `ADVISORS_JSON`; browsing activities and participants remains public.

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
