from flask import Blueprint

def register_blueprints(app):
    from .feed import feed_bp
    from .stats import stats_bp
    from .servers import servers_bp
    from .sources import sources_bp
    from .pipeline_routes import pipeline_bp

    for bp in [feed_bp, stats_bp, servers_bp, sources_bp, pipeline_bp]:
        app.register_blueprint(bp)
