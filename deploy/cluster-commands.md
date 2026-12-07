# 클러스터 적용 명령 (확인 후 실행)

모든 명령은 마스터 노드에서 `sudo k3s kubectl` 또는 `sudo helm --kubeconfig /etc/rancher/k3s/k3s.yaml`로 실행한다.
이미지는 amd64로 빌드했다 (노드가 amd64).

## A. 전용 DB와 role (되돌리기: DROP DATABASE/ROLE)
```sql
CREATE ROLE vuln_app LOGIN PASSWORD '<직접 정한 비밀번호>';
CREATE DATABASE vuln OWNER vuln_app;
```
- 기존 DB(airflow, iceberg_catalog, serving)는 건드리지 않는다.
- 비밀번호는 사용자가 직접 정하고 Secret에만 넣는다.

## B. 이미지를 3개 노드에 올리기 (되돌리기: `k3s ctr images rm`)
```bash
docker save 대신 buildx로 만든 tar: vuln-digest-api-amd64.tar (약 645MB)
scp tar ubuntu@각노드:/tmp/
ssh ubuntu@각노드 'sudo k3s ctr images import /tmp/vuln-digest-api-amd64.tar && rm /tmp/vuln-digest-api-amd64.tar'
```

## C. Secret (되돌리기: kubectl delete secret)
`deploy/k8s/secret.example.yaml`을 복사해 값을 채워 적용. DATABASE_URL 호스트는 `postgres.storage.svc.cluster.local`.

## D. DAG 전달 (shared Airflow를 helm upgrade 하므로 Airflow 구성요소가 재시작됨)
```bash
kubectl -n orchestration create configmap vuln-digest-dag --from-file=vuln_digest_daily.py
helm upgrade airflow apache-airflow/airflow -n orchestration --version 1.22.0 --reuse-values -f values-dags.yaml --dry-run   # 먼저 확인
helm upgrade ... (dry-run이 정상이면 --dry-run 빼고 실행)
```
- 되돌리기: `helm rollback airflow 2 -n orchestration`
- 차트 저장소(apache-airflow) 접근이 마스터에서 되는지 미확인.

## E. 수동 1회 실행
Airflow UI에서 `vuln_digest_daily`를 켜고 수동 실행. 실패 시 pod 로그 확인.

## 실제 적용 때 알게 된 점
- 차트는 마스터의 `~/.cache/helm/repository/airflow-1.22.0.tgz`를 로컬 경로로 지정해 사용 (저장소 등록 없음).
- ConfigMap을 폴더로 마운트하면 심볼릭 링크 때문에 dag-processor가 "recursive loop"로 죽는다 -> subPath로 파일 하나만 마운트 (values-dags.yaml 반영).
- helm upgrade 때 완료된 Job(airflow-run-airflow-migrations, airflow-create-user)이 남아 있으면 "field is immutable"로 실패한다. 업그레이드 전에 `kubectl -n orchestration delete job airflow-run-airflow-migrations airflow-create-user --ignore-not-found`.
- DAG를 고친 뒤에는 `kubectl create configmap vuln-digest-dag --from-file=... --dry-run=client -o yaml | kubectl apply -f -` 후 api-server, dag-processor, scheduler, triggerer를 `rollout restart` (subPath는 자동 반영 안 됨).
- 되돌리기: `helm rollback airflow 2 -n orchestration` (리비전 2가 DAG 적용 전).

## F. 웹 대시보드 (되돌리기: kubectl -n orchestration delete -f web.yaml)
```bash
kubectl apply -f collect-once.yaml   # DB가 비어 있을 때 수집 1회 (Slack 없음)
kubectl apply -f web.yaml            # Deployment + NodePort Service (30800)
# VPN 안에서 http://192.168.22.35:30800/dashboard (노드 3개 어디든 같은 포트)
```
- 인증이 없어 VPN 안에서만 접속한다. 외부망에 열려면 Basic Auth 등을 먼저 붙인다.
- NodePort 기본 범위는 30000-32767이라 8000번은 쓸 수 없다.
- 날짜 파라미터는 `from`, `to` (예: `/dashboard?from=2021-12-01&to=2021-12-31`).
- 이미지를 다시 import한 뒤에는 `kubectl -n orchestration rollout restart deploy/vuln-digest-web`.
