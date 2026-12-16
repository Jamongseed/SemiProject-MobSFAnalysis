# SemiProject-MobSFAnalysis

Android 악성 APK를 대상으로 정적 분석, 동적 분석, DEX 복호화/우회 패치, 재서명, VirusTotal 기반 악성코드 패밀리 식별을 자동화한 MobSF 분석 프로젝트입니다.

본 프로젝트는 MobSF API, ADB, Frida, apktool/smali/baksmali, VirusTotal API를 연계하여 APK 분석 과정을 자동화합니다. 분석 대상 APK를 입력하면 정적 분석에서는 APK 복호화/재패키징 후 MobSF PDF 보고서를 생성하고, 동적 분석에서는 에뮬레이터/디바이스에서 시나리오 기반 UI 조작과 Frida 우회 스크립트를 함께 실행합니다.

## 인증정보 설정

실행 전에 필요한 값만 운영체제나 IDE의 환경변수로 설정해 주세요. Python 스크립트는 `.env` 파일을 자동으로 읽지 않습니다.

- `MOBSF_API_KEY` — MobSF 인증에 사용합니다. 메인 프로그램에서는 변수가 비어 있으면 화면에 표시되지 않는 입력창에서 키를 받습니다.
- `VT_API_KEY` — VirusTotal 조회에 사용합니다.
- `APK_KEYSTORE_PASSWORD` — 로컬 서명용 키 저장소에 사용합니다.

`.env.example`은 변수명만 적은 예시입니다. 실제 값과 키 저장소는 Git에 추가하지 마세요.

## Overview

- MobSF API 기반 APK 업로드, 스캔, PDF 리포트 다운로드
- apktool / smali / baksmali 기반 APK 디컴파일 및 재빌드
- AES-ECB 방식으로 암호화된 DEX 복호화 및 재암호화
- Smali 코드 패치를 통한 감지 로직 우회 APK 생성
- jarsigner / keytool 기반 APK 재서명
- ADB 시나리오 기반 동적 분석 자동화
- MobSF Dynamic Analyzer 연동 및 동적 리포트 수집
- Frida 기반 루팅/프록시/디버깅/탐지 우회 Hook 적용
- VirusTotal API 기반 악성코드 탐지 결과 및 패밀리 정보 조회
  
<img width="1018" height="501" alt="image" src="https://github.com/user-attachments/assets/57bf1f3d-5789-4b1a-9c38-83cfc23a00e2" />
<img width="1045" height="785" alt="image" src="https://github.com/user-attachments/assets/84abcc4c-ca42-47c1-8305-f0d6ed09c79f" />
<img width="1122" height="785" alt="image" src="https://github.com/user-attachments/assets/3f16d1bb-8420-4eba-b31d-3d8370b5bb9d" />

## Tech Stack

### Analysis / Automation

- Python 3
- MobSF API
- ADB
- Frida / frida-tools
- VirusTotal API
- PyYAML
- requests
- colorama
- adbutils

### APK Rebuild / Smali Pipeline

- apktool
- smali
- baksmali
- Java JDK
- keytool
- jarsigner
- pycryptodomex

## Requirements

- Python 3.10+
- Java JDK
- Android Debug Bridge(adb)
- MobSF Server
- Android Emulator 또는 Android 테스트 디바이스
- Frida server
- VirusTotal API Key

MobSF 서버는 코드 기준으로 기본값이 아래 주소로 설정되어 있습니다.

```txt
http://127.0.0.1:8000
```

기본 ADB 디바이스 ID는 동적 분석 실행 시 입력하지 않으면 아래 값이 사용됩니다.

```txt
127.0.0.1:5555
```

## Quick Start

### 1) Clone Repository

```bash
git clone https://github.com/<your-id>/SemiProject-MobSFAnalysis.git
cd SemiProject-MobSFAnalysis
```

### 2) Create Virtual Environment

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate
```

### 3) Install Dependencies

```bash
pip install -r requirements.txt
```

현재 루트 `requirements.txt` 기준 의존성은 다음과 같습니다.

```txt
requests
PyYAML
colorama
frida
frida-tools
adbutils
pycryptodomex==3.23.0
```

VirusTotal 분석 기능을 사용할 경우 `vt-py`가 추가로 필요할 수 있습니다.

```bash
pip install vt-py
```

### 4) Start MobSF Server

MobSF 서버를 먼저 실행한 뒤, 브라우저에서 접속 가능한지 확인합니다.

```txt
http://127.0.0.1:8000
```

MobSF API Key는 MobSF 웹 UI의 API Docs 또는 Settings 영역에서 확인할 수 있습니다.

### 5) Prepare Android Device

에뮬레이터 또는 테스트 디바이스를 ADB로 연결합니다.

```bash
adb devices
```

Frida 기반 우회 분석을 사용할 경우, 디바이스 아키텍처에 맞는 `frida-server`를 디바이스에서 실행해야 합니다.

예시:

```bash
adb push frida-server /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &
```

프로젝트 코드 기준 Frida host 기본값은 다음과 같습니다.

```txt
192.168.56.101:27042
```

환경에 맞게 `main.py`의 `FRIDA_HOST` 값을 수정해서 사용합니다.

## Main Usage

메인 드라이버는 `main.py`입니다.

```bash
python main.py
```

실행 흐름:

1. 분석할 APK 경로 입력
2. MobSF API Key 입력
3. 정적분석(S) 또는 동적분석(D) 선택
4. 선택한 분석 파이프라인 실행

## Static Analysis Pipeline

정적 분석을 선택하면 다음 과정이 실행됩니다.

1. 입력 APK를 프로젝트 루트의 `sample.apk`로 복사
2. `smali-decrypted/apk_pipeline.py` 실행
3. APK 디컴파일
4. 암호화된 DEX 복호화
5. Smali 감지 로직 우회 패치
6. DEX 재어셈블
7. DEX 재암호화
8. APK 재빌드 및 재서명
9. 생성된 APK들을 MobSF에 업로드
10. MobSF 정적 분석 실행
11. PDF 보고서 다운로드
12. 옵션으로 VirusTotal 인텔리전스 조회

실행:

```bash
python main.py
# APK 경로 입력
# MobSF API Key 입력
# S 선택
```

정적 분석 대상 APK:

```txt
smali-decrypted/sample.apk
smali-decrypted/pgsHZz.apk
smali-decrypted/sample_signed_decrypted.apk
smali-decrypted/pgsHZz_signed_decrypted.apk
```

PDF 보고서 출력 위치:

```txt
output/<apk_name>_report.pdf
```

## APK Decrypt / Bypass / Re-sign Pipeline

APK 복호화 및 재서명 파이프라인은 아래 파일에서 수행됩니다.

```txt
smali-decrypted/apk_pipeline.py
smali-decrypted/code.py
```

단독 실행도 가능합니다.

```bash
python smali-decrypted/apk_pipeline.py
```

또는 기존 README 기준 실행법:

```bash
python .\smali-decrypted\code.py
```

주요 처리 내용:

- `sample.apk` 디컴파일
- `assets/pgsHZz.apk` 추출
- 암호화된 DEX 파일 탐색
- AES-ECB 키 기반 DEX 복호화
- `kill-classes.dex` 관련 Smali 디어셈블
- 감지 로직 우회 Smali 패치
- 수정된 Smali를 DEX로 재어셈블
- 우회 DEX 재암호화
- 내부 APK 및 외부 APK 재패키징
- keytool로 keystore 생성
- jarsigner로 APK 재서명

생성되는 APK 예시:

```txt
sample_signed_decrypted.apk
sample_signed_bypass_decrypted.apk
sample_signed_bypass_crypted.apk
pgsHZz_signed_decrypted.apk
pgsHZz_signed_bypass_decrypted.apk
pgsHZz_signed_bypass_crypted.apk
```

## MobSF Static API Module

MobSF 정적 분석 API는 `mobsf_api.py`에서 공통 처리합니다.

주요 기능:

- `/api/v1/upload` APK 업로드
- `/api/v1/scan` 정적 스캔 실행
- `/api/v1/download_pdf` PDF 보고서 다운로드
- MobSF Authorization Header 자동 설정

관련 파일:

```txt
mobsf_api.py
static_analysis.py
main.py
```

`static_analysis.py`는 여러 APK를 대상으로 MobSF 정적 분석을 병렬 실행하는 보조 스크립트입니다.

```bash
python static_analysis.py
```

## Dynamic Analysis Pipeline

동적 분석은 `mobsf_dynamic_driver.py`에서 수행됩니다.

`main.py`에서 동적 분석을 선택하면 내부적으로 아래 드라이버가 실행됩니다.

```bash
python mobsf_dynamic_driver.py \
  --server http://127.0.0.1:8000 \
  --device 127.0.0.1:5555 \
  --apk sample.apk \
  --scenario scenario_sample.yaml \
  --scenario-install scenario_keys.yaml \
  --outdir output \
  --frida-host 192.168.56.101:27042 \
  --frida-script bypass.js \
  --frida-mode attach
```

주요 처리 내용:

- ADB 디바이스 연결 확인
- 화면 깨우기 및 잠금 해제
- MobSF APK 업로드 및 스캔
- 패키지명 추출
- MobSF Dynamic Analyzer 시작
- MobSF 프록시 설정
- Frida attach/spawn 실행
- 설치/권한 처리 시나리오 실행
- 메인 동적 분석 시나리오 실행
- exported activity sweep 실행
- TLS 테스트 실행
- dynamic report JSON 다운로드
- logcat 저장
- web traffic / screenshots 등 동적 분석 아티팩트 수집 시도
- 분석 종료 후 프록시 해제

출력 위치:

```txt
output/run_YYYYMMDD_HHMMSS/
  logcat.txt
  dynamic_report.json
  tls_tests.json
  frida.log
```

## Dynamic Scenario Files

### scenario_sample.yaml

메인 동적 분석 시나리오입니다.

역할:

- 앱 실행
- 권한 부여
- 주요 Activity 이동
- Deep Link 실행
- ScanActivity / ResultActivity 호출
- 홈/뒤로가기 입력

대상 패키지:

```txt
com.ldjSxw.heBbQd
```

주요 Activity:

```txt
com.ldjSxw.heBbQd/.IntroActivity
com.ldjSxw.heBbQd/.MainActivity
com.ldjSxw.heBbQd/.ScanActivity
com.ldjSxw.heBbQd/.ResultActivity
```

### scenario_keys.yaml

설치 및 권한 처리용 키 입력 시나리오입니다.

역할:

- 검사 시작 버튼 조작
- 알 수 없는 앱 설치 허용
- 보안 업데이트 설치 흐름 처리
- 접근성 권한 허용
- 다른 앱 위에 표시 권한 허용
- 백그라운드 실행 허용
- 반복적인 `TAB`, `ENTER`, `Back` 입력 자동화

## Frida Bypass Script

Frida 우회 스크립트는 아래 파일입니다.

```txt
bypass.js
```

주요 Hook 내용:

- `Runtime.exit`, `System.exit`, `Process.killProcess` 차단
- `NetworkSecurityPolicy` 평문 트래픽 허용
- `strstr` 기반 Frida 문자열 탐지 우회
- 루팅 관련 파일 존재 여부 우회
- 디버거 연결 탐지 우회
- Proxy 탐지 우회
- Emulator / Genymotion / VirtualBox 관련 문자열 탐지 완화
- 앱 호출 스택 기반 guarded proxy bypass

## VirusTotal Family Analyzer

VirusTotal 기반 악성코드 패밀리 식별 모듈은 아래 파일입니다.

```txt
family_malware1.py
VT_Auto_Analyzer/family_malware1.py
```

실행:

```bash
python family_malware1.py
```

`main.py`의 정적 분석 종료 후 옵션으로도 실행할 수 있습니다.

분석 내용:

- APK SHA-256 계산
- VirusTotal 파일 리포트 조회
- 탐지 벤더 수 출력
- 대표 위협 분류명 조회
- Trojan / Spyware / Banker / Stealer 등 유형 분석
- FakeCop 계열 여부 식별
- VT 최초 제출 시각 / 마지막 분석 시각 출력
- 악성으로 분류한 개별 벤더 결과 출력

## Components

### 1) Main Driver

File:

```txt
main.py
```

Role:

- 사용자 입력 기반 분석 모드 선택
- 정적 분석 파이프라인 실행
- 동적 분석 드라이버 실행
- VirusTotal 추가 분석 옵션 제공

### 2) MobSF API Wrapper

File:

```txt
mobsf_api.py
```

Role:

- MobSF API 요청 공통 처리
- APK 업로드
- 정적 스캔 실행
- PDF 보고서 다운로드

### 3) MobSF Dynamic Driver

File:

```txt
mobsf_dynamic_driver.py
```

Role:

- ADB 기반 디바이스 제어
- MobSF Dynamic Analyzer 연동
- 시나리오 기반 UI 자동 조작
- Frida attach/spawn 실행
- logcat 및 동적 리포트 수집
- 프록시 설정/해제

### 4) Static Analysis Runner

File:

```txt
static_analysis.py
```

Role:

- 생성된 APK 여러 개를 MobSF에 업로드
- 병렬 정적 분석 실행
- PDF 보고서 저장

### 5) APK Pipeline

Files:

```txt
smali-decrypted/apk_pipeline.py
smali-decrypted/code.py
```

Role:

- APK 디컴파일
- DEX 복호화
- Smali 수정
- DEX 재생성
- APK 재컴파일
- APK 재서명

### 6) Frida Bypass

File:

```txt
bypass.js
```

Role:

- 루팅/프록시/디버깅/Frida 탐지 우회
- 분석 중 앱 종료 방지
- MobSF 프록시 트래픽 수집 보조

### 7) VirusTotal Analyzer

Files:

```txt
family_malware1.py
VT_Auto_Analyzer/family_malware1.py
```

Role:

- SHA-256 해시 계산
- VT 리포트 조회
- 악성코드 유형/행위/패밀리 분류
- 탐지 벤더 결과 출력

## Directory Structure

```txt
SemiProject-MobSFAnalysis-main/
  README.md
  requirements.txt

  main.py
  mobsf_api.py
  mobsf_dynamic_driver.py
  static_analysis.py
  family_malware1.py
  bypass.js

  scenario_sample.yaml
  scenario_keys.yaml

  sample.apk
  frida-server

  VT_Auto_Analyzer/
    family_malware1.py

  smali-decrypted/
    .gitignore
    requirements.txt
    apk_pipeline.py
    code.py
    apktool.bat
    apktool.jar
    baksmali-3.0.9-fat.jar
    smali-3.0.9-fat.jar

  __pycache__/
    family_malware1.cpython-313.pyc
    mobsf_api.cpython-313.pyc
```

## Output Files

정적 분석 결과:

```txt
output/<apk_name>_report.pdf
```

동적 분석 결과:

```txt
output/run_YYYYMMDD_HHMMSS/logcat.txt
output/run_YYYYMMDD_HHMMSS/dynamic_report.json
output/run_YYYYMMDD_HHMMSS/tls_tests.json
output/run_YYYYMMDD_HHMMSS/frida.log
```

APK 파이프라인 결과:

```txt
smali-decrypted/sample_signed_decrypted.apk
smali-decrypted/sample_signed_bypass_decrypted.apk
smali-decrypted/sample_signed_bypass_crypted.apk
smali-decrypted/pgsHZz_signed_decrypted.apk
smali-decrypted/pgsHZz_signed_bypass_decrypted.apk
smali-decrypted/pgsHZz_signed_bypass_crypted.apk
```

## Safety / Ethics

본 프로젝트는 Android 악성코드 분석 자동화 및 보안 교육 목적의 프로젝트입니다.

- 분석 대상 APK는 격리된 테스트 환경에서만 실행해야 합니다.
- 실제 사용자 단말이나 운영 환경에서 실행하지 않습니다.
- 악성코드 샘플, 분석 결과, API Key는 공개 저장소에 업로드하지 않습니다.
- Frida 우회 스크립트와 Smali 패치 코드는 방어적 분석 및 연구 목적으로만 사용합니다.
- 무단 배포, 악성코드 재패키징, 탐지 우회 목적의 악용을 금지합니다.

## Project Status

현재 구현된 기능:

- MobSF 정적 분석 자동화
- MobSF PDF 보고서 자동 다운로드
- APK 복호화/우회/재서명 파이프라인
- Frida 기반 동적 분석 우회 스크립트
- ADB 시나리오 기반 동적 분석 자동화
- MobSF Dynamic Analyzer 리포트 수집
- VirusTotal 악성코드 패밀리 식별
- 설치/권한 처리 자동화 시나리오

## Notes

현재 코드는 특정 샘플 앱 구조를 기준으로 작성되어 있습니다.

주요 하드코딩 대상:

```txt
패키지명: com.ldjSxw.heBbQd
내부 APK: pgsHZz.apk
DEX 우회 대상: kill-classes.dex
AES Key: dbcdcfghijklmaop
Frida host: 192.168.56.101:27042
MobSF URL: http://127.0.0.1:8000
```

다른 APK를 분석하려면 다음 항목을 샘플에 맞게 수정해야 합니다.

- `scenario_sample.yaml`
- `scenario_keys.yaml`
- `smali-decrypted/apk_pipeline.py`의 대상 DEX / Smali 경로
- `bypass.js`의 패키지명 및 탐지 우회 조건
- `main.py`의 Frida host / MobSF 설정
