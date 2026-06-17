use actix_web::{web, App, HttpServer, middleware::Logger};
use std::sync::atomic::AtomicU64;
use sqlx::PgPool;

mod models;
mod utils;
mod handlers;

pub struct AppState {
    pub db: PgPool,
    pub counter: AtomicU64,
    pub jwt_secret: String,
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load environment variables from .env file
    dotenvy::dotenv().ok();
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));

    let db_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let port = std::env::var("PORT")
        .unwrap_or_else(|_| "8080".to_string())
        .parse::<u16>()
        .expect("PORT must be a valid u16");
    let jwt_secret = std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "super_secret_jwt_key_change_me_in_production".to_string());

    log::info!("Connecting to PostgreSQL database at {}...", db_url);
    let pool = PgPool::connect(&db_url)
        .await
        .expect("Failed to connect to database");

    log::info!("Running database migrations...");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run database migrations");

    // Initialize the in-memory counter by scanning existing base64 aliases from DB
    log::info!("Initializing URL counter...");
    let mut initial_counter = 0u64;
    let existing_aliases = sqlx::query("SELECT alias FROM urls")
        .fetch_all(&pool)
        .await;

    if let Ok(aliases) = existing_aliases {
        let mut max_val = 0u64;
        for record in aliases {
            use sqlx::Row;
            if let Ok(alias_str) = record.try_get::<String, _>("alias") {
                if let Some(decoded) = utils::decode_base64(&alias_str) {
                    if decoded > max_val {
                        max_val = decoded;
                    }
                }
            }
        }
        // If we found any valid auto-generated keys, start after the max one
        if max_val > 0 {
            initial_counter = max_val + 1;
        }
    }
    log::info!("URL counter initialized to start at {}", initial_counter);

    let app_state = web::Data::new(AppState {
        db: pool,
        counter: AtomicU64::new(initial_counter),
        jwt_secret,
    });

    log::info!("Starting Actix-web server on port {}...", port);
    HttpServer::new(move || {
        App::new()
            .wrap(Logger::default())
            .app_data(app_state.clone())
            .route("/auth/signup", web::post().to(handlers::signup))
            .route("/auth/login", web::post().to(handlers::login))
            .route("/create", web::post().to(handlers::create_url))
            .route("/get", web::get().to(handlers::get_url))
            .route("/my-urls", web::get().to(handlers::my_urls))
    })
    .bind(("0.0.0.0", port))?
    .run()
    .await
}
