pub async fn user_info(
    adapter: &dyn casdog::services::providers::oauth_provider::OAuthProviderTrait,
    token: &casdog::services::providers::oauth_provider::OAuthToken,
    context: &casdog::services::providers::oauth_provider::OAuthExchangeContext,
) -> casdog::error::AppResult<casdog::services::providers::oauth_provider::ProviderUserInfo> {
    let identity = adapter.verify_identity(token, context).await?;
    adapter
        .get_user_info_verified(token, context, identity)
        .await
}
