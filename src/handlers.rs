use actix_web::{web, HttpRequest, HttpResponse, Responder};
use crate::models::{AuthRequest, AuthResponse, CreateRequest, CreateResponse, GetRequest, UrlInfo};
use crate::AppState;
use crate::utils;

/// Helper to detect PostgreSQL unique constraint violations
fn is_unique_violation(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        db_err.code().as_deref() == Some("23505")
    } else {
        false
    }
}

/// POST /auth/signup
pub async fn signup(
    state: web::Data<AppState>,
    body: web::Json<AuthRequest>,
) -> impl Responder {
    if body.username.trim().is_empty() || body.password.trim().is_empty() {
        return HttpResponse::BadRequest().body("Username and password cannot be empty");
    }

    let hashed_password = match bcrypt::hash(&body.password, bcrypt::DEFAULT_COST) {
        Ok(hashed) => hashed,
        Err(_) => return HttpResponse::InternalServerError().body("Failed to process password"),
    };

    let result = sqlx::query(
        "INSERT INTO users (username, password_hash) VALUES ($1, $2)"
    )
    .bind(&body.username)
    .bind(&hashed_password)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => HttpResponse::Created().body("User registered successfully"),
        Err(err) if is_unique_violation(&err) => {
            HttpResponse::Conflict().body("Username is already taken")
        }
        Err(err) => HttpResponse::InternalServerError().body(err.to_string()),
    }
}

/// POST /auth/login
pub async fn login(
    state: web::Data<AppState>,
    body: web::Json<AuthRequest>,
) -> impl Responder {
    let user_row = sqlx::query(
        "SELECT id, password_hash FROM users WHERE username = $1"
    )
    .bind(&body.username)
    .fetch_optional(&state.db)
    .await;

    let row = match user_row {
        Ok(Some(row)) => row,
        Ok(None) => return HttpResponse::Unauthorized().body("Invalid username or password"),
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };

    use sqlx::Row;
    let id: uuid::Uuid = match row.try_get("id") {
        Ok(id) => id,
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };
    let password_hash: String = match row.try_get("password_hash") {
        Ok(hash) => hash,
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };

    let is_valid = match bcrypt::verify(&body.password, &password_hash) {
        Ok(valid) => valid,
        Err(_) => return HttpResponse::InternalServerError().body("Failed to verify credentials"),
    };

    if !is_valid {
        return HttpResponse::Unauthorized().body("Invalid username or password");
    }

    let token = match utils::generate_token(id, &body.username, &state.jwt_secret) {
        Ok(token) => token,
        Err(_) => return HttpResponse::InternalServerError().body("Failed to generate access token"),
    };

    HttpResponse::Ok().json(AuthResponse { token })
}

/// POST /create
pub async fn create_url(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CreateRequest>,
) -> impl Responder {
    // Basic validation of target URL
    if url::Url::parse(&body.url).is_err() {
        return HttpResponse::BadRequest().body("Invalid URL format. Must include protocol (e.g., http:// or https://)");
    }

    // Authenticate user if authorization header is provided
    let user_id = match utils::parse_authorization(&req, &state.jwt_secret) {
        Ok(uid) => uid,
        Err(err_msg) => return HttpResponse::Unauthorized().body(err_msg),
    };

    // Calculate expiration if TTL is set
    let expires_at = body.ttl_seconds.map(|secs| {
        chrono::Utc::now() + chrono::Duration::seconds(secs as i64)
    });

    let host = req
        .headers()
        .get("Host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost:8080");

    // Case 1: Custom Alias Provided
    if let Some(ref custom_alias) = body.alias {
        let trimmed_alias = custom_alias.trim();
        if trimmed_alias.is_empty() {
            return HttpResponse::BadRequest().body("Custom alias cannot be empty");
        }

        let result = sqlx::query(
            "INSERT INTO urls (alias, original_url, user_id, expires_at) VALUES ($1, $2, $3, $4)"
        )
        .bind(trimmed_alias)
        .bind(&body.url)
        .bind(user_id)
        .bind(expires_at)
        .execute(&state.db)
        .await;

        return match result {
            Ok(_) => HttpResponse::Created().json(CreateResponse {
                alias: trimmed_alias.to_string(),
                short_url: format!("http://{}/{}", host, trimmed_alias),
            }),
            Err(err) if is_unique_violation(&err) => {
                HttpResponse::Conflict().body("Custom alias already exists")
            }
            Err(err) => HttpResponse::InternalServerError().body(err.to_string()),
        };
    }

    // Case 2: Auto-Generate Alias (Counter-based with collision retries)
    let mut retries = 0;
    loop {
        let current_val = state.counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let generated_alias = utils::encode_base64(current_val);

        let result = sqlx::query(
            "INSERT INTO urls (alias, original_url, user_id, expires_at) VALUES ($1, $2, $3, $4)"
        )
        .bind(&generated_alias)
        .bind(&body.url)
        .bind(user_id)
        .bind(expires_at)
        .execute(&state.db)
        .await;

        match result {
            Ok(_) => {
                return HttpResponse::Created().json(CreateResponse {
                    alias: generated_alias.clone(),
                    short_url: format!("http://{}/{}", host, generated_alias),
                });
            }
            Err(err) if is_unique_violation(&err) => {
                retries += 1;
                if retries > 100 {
                    return HttpResponse::InternalServerError().body("Unable to generate a unique short URL after multiple retries");
                }
                continue; // Retry with next counter value
            }
            Err(err) => {
                return HttpResponse::InternalServerError().body(err.to_string());
            }
        }
    }
}

/// GET /get
pub async fn get_url(
    state: web::Data<AppState>,
    body: web::Json<GetRequest>,
) -> impl Responder {
    let alias = utils::extract_alias(&body.short_url);

    let row_result = sqlx::query(
        "SELECT original_url, expires_at FROM urls WHERE alias = $1"
    )
    .bind(&alias)
    .fetch_optional(&state.db)
    .await;

    let row = match row_result {
        Ok(Some(row)) => row,
        Ok(None) => return HttpResponse::NotFound().body("Short URL not found"),
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };

    use sqlx::Row;
    let original_url: String = match row.try_get("original_url") {
        Ok(url) => url,
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };
    let expires_at: Option<chrono::DateTime<chrono::Utc>> = match row.try_get("expires_at") {
        Ok(exp) => exp,
        Err(err) => return HttpResponse::InternalServerError().body(err.to_string()),
    };

    // Lazy eviction check
    if let Some(exp) = expires_at {
        if exp < chrono::Utc::now() {
            // Delete expired record
            let _ = sqlx::query("DELETE FROM urls WHERE alias = $1")
                .bind(&alias)
                .execute(&state.db)
                .await;
            return HttpResponse::Gone().body("Short URL has expired");
        }
    }

    // Increment click counter
    let _ = sqlx::query("UPDATE urls SET clicks = clicks + 1 WHERE alias = $1")
        .bind(&alias)
        .execute(&state.db)
        .await;

    HttpResponse::Found()
        .insert_header(("Location", original_url))
        .finish()
}

/// GET /my-urls
pub async fn my_urls(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> impl Responder {
    let user_id = match utils::parse_authorization(&req, &state.jwt_secret) {
        Ok(Some(uid)) => uid,
        Ok(None) => return HttpResponse::Unauthorized().body("Missing or invalid authorization header"),
        Err(err_msg) => return HttpResponse::Unauthorized().body(err_msg),
    };

    let query_result = sqlx::query_as::<_, UrlInfo>(
        "SELECT alias, original_url, created_at, expires_at, clicks FROM urls WHERE user_id = $1 ORDER BY created_at DESC"
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await;

    match query_result {
        Ok(urls) => HttpResponse::Ok().json(urls),
        Err(err) => HttpResponse::InternalServerError().body(err.to_string()),
    }
}
