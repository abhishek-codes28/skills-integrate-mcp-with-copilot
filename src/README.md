# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher-only signup and unregister actions
- Hashed administrator password verification and secure session cookies

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Configure the teacher account and session signing key in the environment. Generate a password hash (the password is entered without being echoed):

   ```sh
   export ADMIN_USERNAME=teacher
   export ADMIN_PASSWORD_HASH="$(python -c 'import base64, getpass, hashlib, secrets; salt=secrets.token_bytes(16); password=getpass.getpass("Teacher password: ").encode(); digest=hashlib.pbkdf2_hmac("sha256", password, salt, 600000); print("pbkdf2_sha256$600000$"+base64.b64encode(salt).decode()+"$"+base64.b64encode(digest).decode())')"
   export SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
   ```

   For local HTTP development, set `COOKIE_SECURE=false` (the default). Set `COOKIE_SECURE=true` when serving the application over HTTPS. Keep these values outside source control and use a secrets manager in production.

3. Run the application:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                                  |
| ------ | ----------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count         |
| GET    | `/auth/me`                                                        | Check whether the current browser session is authenticated                   |
| POST   | `/auth/login`                                                     | Log in with a JSON body containing `username` and `password`                 |
| POST   | `/auth/logout`                                                    | End the authenticated browser session                                        |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up a student (teacher login required)                                  |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher login required)                             |

Administrator credentials are configured with `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH`; `SESSION_SECRET` must be at least 32 bytes. Password hashes use the `pbkdf2_sha256$iterations$base64-salt$base64-digest` format with at least 100,000 iterations. Login sessions expire after eight hours and are stored in HttpOnly, SameSite=Strict cookies.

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
