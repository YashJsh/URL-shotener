use actix_web::HttpRequest;
use jsonwebtoken::{encode, decode, Header, Validation, EncodingKey, DecodingKey};
use serde::{Serialize, Deserialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,      // user_id
    pub username: String,
    pub exp: usize,     // expiration timestamp
}

/// Encode a u64 counter into a URL-safe Base64 string without padding
pub fn encode_base64(mut value: u64) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if value == 0 {
        return "A".to_string();
    }
    let mut result = String::new();
    while value > 0 {
        let rem = (value & 63) as usize;
        result.push(CHARSET[rem] as char);
        value >>= 6;
    }
    // Reverse it so the most significant bits are first
    result.chars().rev().collect()
}

/// Decode a URL-safe Base64 string back into a u64 counter
pub fn decode_base64(alias: &str) -> Option<u64> {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if alias.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for c in alias.chars() {
        let pos = CHARSET.iter().position(|&x| x as char == c)?;
        value = value.checked_mul(64)?.checked_add(pos as u64)?;
    }
    Some(value)
}

/// Generate JWT token for user
pub fn generate_token(user_id: Uuid, username: &str, secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let expiration = chrono::Utc::now()
        .checked_add_signed(chrono::Duration::days(1))
        .expect("valid timestamp")
        .timestamp() as usize;

    let claims = Claims {
        sub: user_id,
        username: username.to_string(),
        exp: expiration,
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

/// Verify JWT token and return claims
pub fn verify_token(token: &str, secret: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::default();
    validation.validate_exp = true;
    let token_data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )?;
    Ok(token_data.claims)
}

/// Extract and verify user_id from HttpRequest Authorization header.
/// Returns Ok(None) if no header is present.
/// Returns Ok(Some(Uuid)) if a valid token is present.
/// Returns Err(msg) if a token is present but invalid/expired.
pub fn parse_authorization(req: &HttpRequest, secret: &str) -> Result<Option<Uuid>, &'static str> {
    if let Some(auth_header) = req.headers().get("Authorization") {
        let auth_str = auth_header.to_str().map_err(|_| "Invalid authorization header encoding")?;
        if !auth_str.starts_with("Bearer ") {
            return Err("Authorization header must start with Bearer");
        }
        let token = &auth_str[7..];
        let claims = verify_token(token, secret).map_err(|_| "Invalid or expired authorization token")?;
        Ok(Some(claims.sub))
    } else {
        Ok(None)
    }
}

/// Extract the alias (last segment) from a full URL or fallback to the input string if not a URL.
pub fn extract_alias(input: &str) -> String {
    if let Ok(parsed_url) = url::Url::parse(input) {
        if let Some(last_segment) = parsed_url.path_segments().and_then(|s| s.last()) {
            if !last_segment.is_empty() {
                return last_segment.to_string();
            }
        }
    }
    input.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_base64() {
        assert_eq!(encode_base64(0), "A");
        assert_eq!(encode_base64(1), "B");
        assert_eq!(encode_base64(63), "_");
        // 64 should be "BA" since 64 = 1 * 64^1 + 0 * 64^0 -> mapped to 'B' and 'A'
        assert_eq!(encode_base64(64), "BA");
    }

    #[test]
    fn test_decode_base64() {
        assert_eq!(decode_base64("A"), Some(0));
        assert_eq!(decode_base64("B"), Some(1));
        assert_eq!(decode_base64("_"), Some(63));
        assert_eq!(decode_base64("BA"), Some(64));
        assert_eq!(decode_base64(""), None);
        assert_eq!(decode_base64("invalid*char"), None);
    }

    #[test]
    fn test_jwt_token() {
        let user_id = Uuid::new_v4();
        let username = "testuser";
        let secret = "secret_key_for_testing";
        let token = generate_token(user_id, username, secret).unwrap();
        let claims = verify_token(&token, secret).unwrap();
        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.username, username);
    }

    #[test]
    fn test_extract_alias() {
        assert_eq!(extract_alias("http://localhost:8080/my-custom-alias"), "my-custom-alias");
        assert_eq!(extract_alias("https://short.io/xyz"), "xyz");
        assert_eq!(extract_alias("direct-alias"), "direct-alias");
        assert_eq!(extract_alias(""), "");
    }
}
