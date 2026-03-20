"""APScheduler setup — daily pipeline trigger."""
import logging

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

logger = logging.getLogger(__name__)
_scheduler = BackgroundScheduler()


def init_scheduler(app):
    """Register the daily pipeline job and start the scheduler."""
    from pipeline import run_pipeline

    hour = app.config.get("PIPELINE_HOUR", 2)
    minute = app.config.get("PIPELINE_MINUTE", 0)

    _scheduler.add_job(
        func=run_pipeline,
        args=[app],
        kwargs={"triggered_by": "scheduler"},
        trigger=CronTrigger(hour=hour, minute=minute),
        id="daily_pipeline",
        replace_existing=True,
        misfire_grace_time=3600,    # allow up to 1h late if server was down
    )

    _scheduler.start()
    logger.info("Scheduler started — pipeline will run daily at %02d:%02d UTC.", hour, minute)


def shutdown_scheduler():
    if _scheduler.running:
        _scheduler.shutdown(wait=False)
