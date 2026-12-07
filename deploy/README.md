# 클러스터 배포 (아직 적용 전)

| 파일 | 용도 |
|---|---|
| k8s/secret.example.yaml | DB 주소, Slack 토큰/채널을 담는 Secret 예시 (값 비어 있음) |
| k8s/cronjob.yaml | Airflow 없이 쓰는 일일 CronJob (pod 1개) |
| airflow/vuln_digest_daily.py | Airflow DAG (KubernetesPodOperator, pod 1개) |

둘 중 하나만 쓴다. 이미지는 레지스트리가 없어 각 노드에 직접 올린다 (아래 순서 참고).

## 적용 순서 (사용자 확인 후 진행)
1. 클러스터 Postgres에 전용 DB와 role 생성
2. 이미지를 tar로 저장해 3개 노드에 import (`docker save` -> scp -> `k3s ctr images import`)
3. Secret 적용
4. CronJob 적용 또는 DAG 배치
5. 수동 1회 실행으로 확인

## 미확인 사항
- Airflow dags 폴더(/opt/airflow/dags)에 연결된 볼륨이 보이지 않음 -> DAG를 넣는 방법을 정해야 함
- KubernetesPodOperator가 쓰는 서비스 계정의 pod 생성 권한 (RBAC)
- 스케줄 시각 (임시로 09:00 KST)
