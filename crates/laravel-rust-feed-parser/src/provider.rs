//! Laravel for Rust service provider registering [`FeedParserConfig`] and [`FeedReader`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::{FeedParserConfig, FeedReader};

/// Registers the `feed_parser` configuration section and [`FeedReader`] singleton.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_feed_parser::FeedParserServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(FeedParserServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct FeedParserServiceProvider;

impl FeedParserServiceProvider {
    /// Create a new [`FeedParserServiceProvider`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for FeedParserServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config().section::<FeedParserConfig>().clone();
            FeedReader::new(config).map_err(|err| laravel::abort_with(500, err.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<FeedParserConfig>();
        config
            .validate()
            .map_err(|err| laravel::abort_with(500, err.to_string()))?;
        app.resolve::<FeedReader>().await?;
        Ok(())
    }
}
