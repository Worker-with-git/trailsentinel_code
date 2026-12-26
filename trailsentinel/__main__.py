from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import DATA_DIR
from . import eventhistory as eh
from . import sync

IMPORT_WHAT = ("all", "own", "cloudtrail", "journals", "flaws", "labels", "sessions", "synthetic")
MODEL_KINDS = ("rules", "markov", "lstm-ae")
MODEL_VARIANTS = ("direct", "service", "login")
MARKOV_STATES = ("token", "token-error")

def region_time(value: str):
    region, sep, when = value.partition("=")
    if not sep or region not in eh.REGIONS:
        raise argparse.ArgumentTypeError(
            f"нужно РЕГИОН=ВРЕМЯ, регион — {' или '.join(eh.REGIONS)}: {value}")
    return region, eh.parse_time(when)

def utc_time(value: str):
    try:
        return eh.parse_time(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"нужно время ISO 8601 с часовым поясом: {value}") from exc

def batch_name(value: str) -> str:
    import re
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
        raise argparse.ArgumentTypeError(f"имя партии — [a-z0-9-], до 63 знаков: {value}")
    return value

def k_value(value: str) -> str:
    if value == "auto":
        return value
    try:
        k = float(value)
    except ValueError:
        k = float("nan")
    if not k > 0 or k == float("inf"):
        raise argparse.ArgumentTypeError(f"k — auto или положительное число: {value}")
    return value

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m trailsentinel",
                                description="TrailSentinel — команды приложения")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="сбор сырых данных и архив незаменимых")
    s.add_argument("--profile", required=True, help="профиль AWS с сессией agent-* (обязателен)")
    s.add_argument("--only", action="append", choices=sync.ALL_PARTS,
                   help=f"только эта часть; можно несколько раз (без --only: {', '.join(sync.PARTS)})")
    s.add_argument("--data-dir", type=Path, default=DATA_DIR)
    s.add_argument("--eh-start", action="append", type=region_time, default=[],
                   metavar="РЕГИОН=ВРЕМЯ", help="явное начало окна Event History (первый прогон)")
    s.add_argument("--min-interval-hours", type=float,
                   help="пропустить (skipped:recent), если успешный сбор моложе N ч — для таймера")
    s.add_argument("--min-interval-minutes", type=float,
                   help="пропустить (skipped:recent), если успешный быстрый/полный сбор моложе N мин")
    s.add_argument("--fast", action="store_true",
                   help="быстрый сбор Уровня A (только trail и ops, без Event History и archive)")
    s.add_argument("--ops-interval-minutes", type=float,
                   help="с --fast: опрашивать ops-бакет не чаще раз в N мин (экономия S3 LIST)")
    s.add_argument("--import-after", action="store_true",
                   help="после успешного сбора выполнить инкрементальный `import own --if-changed`")
    s.add_argument("--trigger", choices=("manual", "timer"), default="manual")
    s.add_argument("--trail-full", action="store_true",
                   help="перечислить весь trail, а не дни с прошлого успешного прогона")
    s.add_argument("--min-interval", type=float, default=eh.MIN_INTERVAL_S, help=argparse.SUPPRESS)
    i = sub.add_parser("import", help="импорт сырых файлов в БД (AWS не вызывается)")
    i.add_argument("what", choices=IMPORT_WHAT, help="что импортировать")
    i.add_argument("--if-changed", action="store_true",
                   help="пропустить пересчёт меток и сессий, если новых/изменившихся файлов нет и версии актуальны")
    i.add_argument("--remove", type=batch_name, metavar="ПАРТИЯ",
                   help="только с synthetic: удалить партию из БД (файлы на диске не трогаются)")
    i.add_argument("--data-dir", type=Path, default=DATA_DIR)
    st = sub.add_parser("status", help="состояние хранилища, сбора и архива (только чтение, AWS не вызывается)")
    st.add_argument("--json", action="store_true", help="вывести JSON вместо текста")
    st.add_argument("--data-dir", type=Path, default=DATA_DIR)
    sl = sub.add_parser("slice", help="срез данных и разбиение по времени для моделей (только чтение БД)")
    sl.add_argument("--name", required=True, help="имя каталога data/slices/<имя>")
    sl.add_argument("--train-end", required=True, type=utc_time, help="конец train = начало validation")
    sl.add_argument("--val-end", required=True, type=utc_time, help="конец validation = начало test")
    sl.add_argument("--cut", required=True, type=utc_time, help="срез: конец test, не позже горизонта данных")
    sl.add_argument("--t0", type=utc_time, help="начало train (по умолчанию T0)")
    sl.add_argument("--ip-ranges", type=Path, help="ip-ranges.json (по умолчанию — самый новый в raw/ip-ranges/)")
    sl.add_argument("--data-dir", type=Path, default=DATA_DIR)
    mode = sl.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="построить заново и сравнить sha256, ничего не записывая")
    mode.add_argument("--overwrite", action="store_true", help="заменить существующий срез")
    m = sub.add_parser("model", help="модели v1 на срезе: обучение, оценки и отчёт (только чтение БД)")
    msub = m.add_subparsers(dest="action", required=True)
    mf = msub.add_parser("fit", help="обучить модель на train среза, оценить части, записать data/models/<срез>/<имя>")
    mf.add_argument("--slice", required=True, help="имя среза data/slices/<имя>")
    mf.add_argument("--model", required=True, choices=MODEL_KINDS)
    mf.add_argument("--variant", default="service", choices=MODEL_VARIANTS, help="вариант E1 (по умолчанию service)")
    mf.add_argument("--state", default="token", choices=MARKOV_STATES, help="Марков: состояние (по умолчанию token)")
    mf.add_argument("--k", default="auto", type=k_value, help="Марков: k сглаживания или auto — по validation")
    mf.add_argument("--no-weights", action="store_true", help="Марков и LSTM-AE: без весов групп (опыт E5)")
    mf.add_argument("--selection", action="store_true", help="для подбора на dev: читать только train и validation")
    mf.add_argument("--exclude-train-denied", action="store_true", help="E2: убрать события denied из train")
    mf.add_argument("--seed", type=int, default=0, help="seed bootstrap и обучения LSTM-AE (по умолчанию 0)")
    mf.add_argument("--bootstrap", type=int, default=1000, help="повторов bootstrap (по умолчанию 1000)")
    mf.add_argument("--name", help="имя каталога модели (по умолчанию — по модели и параметрам)")
    mf.add_argument("--overwrite", action="store_true", help="заменить существующую модель")
    mf.add_argument("--data-dir", type=Path, default=DATA_DIR)
    mc = msub.add_parser("check", help="повторить модель с параметрами манифеста и сравнить sha256")
    mc.add_argument("--slice", required=True, help="имя среза")
    mc.add_argument("--name", required=True, help="имя каталога модели")
    mc.add_argument("--data-dir", type=Path, default=DATA_DIR)
    me = msub.add_parser("evaluate", help="оценить сохранённую модель на dev или сравнить зафиксированные модели на test")
    me.add_argument("--slice", required=True, help="имя среза")
    me.add_argument("--part", required=True, choices=("validation", "test"))
    me.add_argument("--batch", required=True, type=batch_name, help="партия разметки для выбранной части")
    me.add_argument("--batch-sha256", required=True, help="events_sha256 из манифеста партии")
    me.add_argument("--name", help="одна модель для validation и dev")
    me.add_argument("--selection", type=Path, help="файл зафиксированного выбора для test")
    me.add_argument("--bootstrap", type=int, default=1000, help="повторов bootstrap на test (по умолчанию 1000)")
    me.add_argument("--out", type=Path, help="новый файл JSON с полным отчётом")
    me.add_argument("--data-dir", type=Path, default=DATA_DIR)
    mp = msub.add_parser("select", help="зафиксировать сравнения, пороги и выбор по отчётам dev")
    mp.add_argument("--out", required=True, type=Path, help="новый файл зафиксированного выбора")
    mp.add_argument("reports", nargs="+", type=Path, help="JSON-отчёты оценки dev")
    sy = sub.add_parser("synthetic", help="синтетические атаки: партия в data/synthetic/<имя> (только чтение БД; "
                                          "AWS — только симулятор IAM)")
    sysub = sy.add_subparsers(dest="action", required=True)
    sg = sysub.add_parser("generate", help="построить партию: сценарии, исходы, видимость, манифест")
    sg.add_argument("--batch", required=True, type=batch_name, help="имя каталога data/synthetic/<имя>")
    sg.add_argument("--start", required=True, type=utc_time, help="начало окна атак")
    sg.add_argument("--end", required=True, type=utc_time, help="конец окна атак = отсечка данных мира")
    sg.add_argument("--seed", required=True, type=int)
    sg.add_argument("--per-mode", type=int, default=3, help="сценариев на семейство и режим (по умолчанию 3)")
    sg.add_argument("--family", action="append", help="только это семейство; можно несколько")
    sg.add_argument("--dev", action="store_true", help="только семейства с in_dev (dev-партия, D5)")
    sg.add_argument("--no-denied-data", action="store_true",
                    help="отказ в data event не пишется в журнал (параметр видимости; по умолчанию пишется)")
    src = sg.add_mutually_exclusive_group(required=True)
    src.add_argument("--profile", help="профиль AWS с сессией agent-* для симулятора IAM (только чтение)")
    src.add_argument("--offline", action="store_true", help="только кэш симулятора, без AWS")
    sg.add_argument("--overwrite", action="store_true", help="заменить существующую партию")
    sg.add_argument("--data-dir", type=Path, default=DATA_DIR)
    sc = sysub.add_parser("check", help="повторить партию по манифесту без AWS и сравнить sha256")
    sc.add_argument("--batch", required=True, type=batch_name)
    sc.add_argument("--data-dir", type=Path, default=DATA_DIR)
    sr = sysub.add_parser("realism", help="проверка реализма V1–V4 (шаг 4.5): партия против настоящих записей; "
                                          "с --slice — перерисовка сессий части среза (V4)")
    sr.add_argument("--batch", required=True, type=batch_name, help="партия data/synthetic/<имя>")
    sr.add_argument("--slice", help="срез для V4; без него — только V1–V3")
    sr.add_argument("--part", choices=("train", "validation", "test"), default="test", help="часть среза для V4")
    sr.add_argument("--variant", choices=("direct", "service", "login"), default="service",
                    help="вариант E1 для признаков и моделей V4")
    sr.add_argument("--models", type=Path, help="каталог моделей среза (по умолчанию data/models/<срез>)")
    sr.add_argument("--seed", type=int, default=20261128, help="seed перерисовки V4")
    srs = sr.add_mutually_exclusive_group()
    srs.add_argument("--profile", help="профиль AWS с сессией agent-* для недостающих решений симулятора (V4)")
    srs.add_argument("--offline", action="store_true", help="только кэш симулятора, без AWS")
    sr.add_argument("--out", type=Path, help="полный отчёт JSON в файл")
    sr.add_argument("--data-dir", type=Path, default=DATA_DIR)
    fp = sysub.add_parser("flaws-pool", help="локальный пул D6 и последовательности для оценки детекторов")
    fp.add_argument("--download", help="дата каталога raw/flaws в формате ГГГГ-ММ-ДД")
    fp.add_argument("--start", type=utc_time, help="начало пула включительно")
    fp.add_argument("--end", type=utc_time, help="конец пула исключительно")
    fp.add_argument("--check", action="store_true", help="собрать по сохранённым границам и сравнить SHA-256")
    fp.add_argument("--data-dir", type=Path, default=DATA_DIR)
    wk = sub.add_parser("worker", help="фоновый worker детекции с checkpoint (только PostgreSQL и data/models, без AWS)")
    wmode = wk.add_mutually_exclusive_group()
    wmode.add_argument("--once", action="store_true", help="выполнить один цикл оценки и выйти (по умолчанию)")
    wmode.add_argument("--loop", action="store_true", help="работать в цикле с интервалом --interval до остановки")
    wk.add_argument("--interval", type=float, default=15.0, help="пауза между циклами в секундах для --loop (по умолчанию 15)")
    wk.add_argument("--batch-size", type=int, default=100, help="число сессий на транзакцию (по умолчанию 100)")
    wk.add_argument("--dataset", default="own", help="набор сессий для оценки (по умолчанию own)")
    wk.add_argument("--worker-name", default="default", help="имя экземпляра в worker_state (по умолчанию default)")
    wk.add_argument("--data-dir", type=Path, default=DATA_DIR)
    ap = sub.add_parser("app", help="веб-приложение FastAPI (только 127.0.0.1, без AWS)")
    apsub = ap.add_subparsers(dest="action", required=True)
    acu = apsub.add_parser("create-user", help="создать пользователя (пароль читается без эха)")
    acu.add_argument("--username", required=True, help="имя пользователя [a-zA-Z0-9._-]")
    acu.add_argument("--role", choices=("analyst", "admin"), default="analyst", help="роль (по умолчанию analyst)")
    acu.add_argument("--password-stdin", action="store_true",
                     help="прочитать пароль из первой строки stdin (для автоматизации без флага --password)")
    adu = apsub.add_parser("disable-user", help="отключить пользователя и мгновенно отозвать его сессии")
    adu.add_argument("--username", required=True)
    aeu = apsub.add_parser("enable-user", help="включить ранее отключённого пользователя")
    aeu.add_argument("--username", required=True)
    asrv = apsub.add_parser("serve", help="запустить HTTP-сервер FastAPI (только loopback)")
    asrv.add_argument("--host", default="127.0.0.1", help="адрес привязки (только 127.0.0.1 / localhost / ::1)")
    asrv.add_argument("--port", type=int, default=8000, help="порт (по умолчанию 8000)")
    asrv.add_argument("--worker-name", default="default", help="имя worker в worker_state (по умолчанию default)")
    asrv.add_argument("--data-dir", type=Path, default=DATA_DIR)
    asrv.add_argument("--log-level", choices=("critical", "error", "warning", "info", "debug"), default="info")
    return p

def parse_args(argv=None) -> argparse.Namespace:
    args = build_parser().parse_args(argv)
    if args.cmd == "sync":
        args.eh_start = dict(args.eh_start)
    return args

def main(argv=None) -> int:
    args = parse_args(argv)
    if args.cmd == "sync":
        if args.fast and args.only:
            print("--fast нельзя совмещать с --only", file=sys.stderr)
            return 2
        return sync.run(args)
    if args.cmd == "import":
        if args.remove and args.what != "synthetic":
            print("--remove — только для import synthetic", file=sys.stderr)
            return 2
        from .ingest import run as ingest_run
        return ingest_run.main(args)
    if args.cmd == "status":
        from . import status
        return status.main(args)
    if args.cmd == "slice":
        from .features import slices
        return slices.main(args)
    if args.cmd == "model":
        if args.action in ("evaluate", "select"):
            from .evaluation import experiment

            return experiment.main(args)
        if args.action == "fit" and args.model == "rules" and (args.state != "token" or args.k != "auto"
                                                               or args.no_weights):
            print("--state и --k доступны для Маркова, --no-weights — для Маркова и LSTM-AE", file=sys.stderr)
            return 2
        if args.action == "fit" and args.model == "lstm-ae" and (args.state != "token" or args.k != "auto"):
            print("--state и --k доступны для Маркова", file=sys.stderr)
            return 2
        from .models import run as model_run
        return model_run.main(args)
    if args.cmd == "synthetic":
        if args.action == "flaws-pool":
            from .synthetic import flaws_pool
            return flaws_pool.main(args)
        from .synthetic import run as synthetic_run
        return synthetic_run.main(args)
    if args.cmd == "worker":
        if args.interval <= 0:
            print("--interval должно быть положительным", file=sys.stderr)
            return 2
        if args.batch_size < 1:
            print("--batch-size должно быть не меньше 1", file=sys.stderr)
            return 2
        from .worker import runner as worker_runner
        return worker_runner.main(args)
    if args.cmd == "app":
        from .app import cli as app_cli
        return app_cli.main(args)
    return 2

if __name__ == "__main__":
    sys.exit(main())
