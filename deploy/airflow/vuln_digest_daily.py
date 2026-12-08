"""Airflow DAG: 하루 한 번 pod 하나로 수집 -> Slack 메시지 전송.

pod를 하나로 두는 이유: local-path 볼륨은 노드에 묶여 있어 단계마다 pod를 나누면 파일을 공유할 수 없다.
이 파일은 ConfigMap(vuln-digest-dag)으로 Airflow pod의 /opt/airflow/dags/에 마운트한다 (deploy/airflow/values-dags.yaml).
"""

from datetime import datetime

from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator
from airflow.sdk import DAG
from kubernetes.client import models as k8s

with DAG(
    dag_id="vuln_digest_daily",
    schedule="0 0 * * *",  # 00:00 UTC = 09:00 KST (추정, 확인 필요)
    start_date=datetime(2026, 12, 1),
    catchup=False,
    max_active_runs=1,
    tags=["vuln-digest"],
):
    KubernetesPodOperator(
        task_id="collect_report_send",
        name="vuln-digest-daily",
        namespace="orchestration",
        image="vuln-digest-api:local",
        image_pull_policy="IfNotPresent",
        cmds=["sh", "-c", "python -m app.pipeline && python -m app.slack"],
        env_vars=[k8s.V1EnvVar(name="DATA_ROOT", value="/data")],
        env_from=[k8s.V1EnvFromSource(secret_ref=k8s.V1SecretEnvSource(name="vuln-digest"))],
        container_resources=k8s.V1ResourceRequirements(
            requests={"cpu": "250m", "memory": "512Mi"}, limits={"memory": "2Gi"}
        ),
        volumes=[k8s.V1Volume(name="data", empty_dir=k8s.V1EmptyDirVolumeSource())],
        volume_mounts=[k8s.V1VolumeMount(name="data", mount_path="/data")],
        get_logs=True,
        on_finish_action="delete_pod",
        startup_timeout_seconds=600,
    )
