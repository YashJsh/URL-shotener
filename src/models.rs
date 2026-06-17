use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};

#[derive(Debug, Deserialize)]
pub struct AuthRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateRequest {
    pub url: String,
    pub alias: Option<String>,
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct CreateResponse {
    pub alias: String,
    pub short_url: String,
}

#[derive(Debug, Deserialize)]
pub struct GetRequest {
    #[serde(rename = "shortUrl")]
    pub short_url: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct UrlInfo {
    pub alias: String,
    pub original_url: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub clicks: i32,
}
