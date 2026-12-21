# PolicyApprovalGate

[English](README.md) | [日本語](README.ja.md)

[![CI](https://github.com/nobuo-miura/PolicyApprovalGate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nobuo-miura/PolicyApprovalGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nobuo-miura/PolicyApprovalGate?include_prereleases)](https://github.com/nobuo-miura/PolicyApprovalGate/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/nobuo-miura/PolicyApprovalGate)](go.mod)
[![License](https://img.shields.io/github/license/nobuo-miura/PolicyApprovalGate)](LICENSE)

PolicyApprovalGateは、Claude CodeとCodex CLIがシェルコマンドを実行する前に、その内容をローカルルールで検査するPreToolUseフックです。Claude Codeでは、Read / Write / Editによる直接のファイル操作も検査します。

危険なコマンド、保護ブランチへのpush、プロジェクト外や機微なパスへのアクセスを検出し、判定を監査ログへ記録します。判定にAIやLLMは使わないため、同じ入力には常に同じ結果を返します。

> [!IMPORTANT]
> PolicyApprovalGateは、ホスト側の権限管理、サンドボックス、人による確認を補助するツールです。完全なシェル解析器やセキュリティ境界ではなく、単独で最後の防御線になるものではありません。

![Claude Codeが~/.sshの読み取りを遮断される様子](images/ss.gif)

上の例では、Claude Codeによる`~/.ssh`の読み取りを拒否し、その理由をホストへ返しています。

## 主な機能

- AIやLLMを使わない、ローカルでの決定論的な判定
- ルートディレクトリや現在のユーザーのホームディレクトリに対する再帰的な強制削除を常時拒否
- 設定可能なコマンドルールと、保護ブランチへのpush制御
- プロジェクト内外、機微なパス、PolicyApprovalGate自身のファイルに対する読み取り・書き込み・削除ポリシー
- `cd`、wrapper、symlinkを考慮したパス追跡と、Windows PowerShellからの限定的なパス抽出
- Claude CodeのRead / Write / Editにも、シェル経由の操作と同じパスポリシーを適用
- Codexの`apply_patch`から変更対象のパスを抽出して検査
- Claude Codeの`ask`とCodexのdeny変換をホスト別に処理
- ローテーション、ハッシュ記録、best-effortの機密情報マスキングに対応した監査と、CLIによる設定・hook管理

## 対応環境

- Claude CodeまたはCodex CLIのPreToolUse hooks
- 通常サポート: macOS、Linux
- 実験的サポート: Windows

WindowsもCIでビルドと単体テストを行っていますが、PowerShellを完全には解析できないため実験的サポートです。詳しくは「[WindowsとPowerShell](#windowsとpowershell)」を参照してください。Go 1.27以降が必要なのは、ソースからビルドする場合だけです。

2026-12-04に、macOSで実際のCLIとローカルの模擬APIを使い、次のフック動作を確認しました。

| ホスト | 確認バージョン | 確認したツール |
| --- | --- | --- |
| Codex CLI | 0.173.0 | `Bash`、独立した`apply_patch` |
| Claude Code | 2.1.332 | `Bash`、`Write` |

Windowsのfixtureは、2026-08-11時点のCodex CLI 0.147.0とClaude Code 2.1.220を基準にしています。

## クイックスタート

### 1. インストール

インストーラは`~/.policygate/bin`へ配置し、初期設定ファイルも作成します。**管理者権限は不要です。**

```bash
curl -fsSLO https://raw.githubusercontent.com/nobuo-miura/PolicyApprovalGate/main/install.sh
less install.sh   # 中身を読んでから実行してください
sh install.sh
```

Windowsは `install.ps1` を同じ手順で使います。

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/nobuo-miura/PolicyApprovalGate/main/install.ps1 -OutFile install.ps1
Get-Content install.ps1   # 中身を読んでから実行してください
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

| フラグ | 説明 |
| --- | --- |
| `--version TAG` / `-Version TAG` | 特定のリリースを指定（既定は最新） |
| `--dir PATH` / `-Dir PATH` | 配置先を指定（既定は `~/.policygate/bin`） |

現在のcheckoutをGo 1.27以降でビルドする場合は次のとおりです。

```bash
go build -o policygate ./cmd/policygate
```

Go経由でもインストールできます。

```bash
go install github.com/nobuo-miura/policyapprovalgate/cmd/policygate@latest
```

`go install`ではrelease workflowのversion情報が埋め込まれないため、`policygate version`は`dev`と表示されます。バージョン付きのrelease binaryが必要な場合は、release installerを使用してください。

以降のコマンドは、配置先が`PATH`に含まれている前提です。含まれていない場合は、installerが表示した`~/.policygate/bin/policygate`などの絶対パスを使用してください。

### 2. 設定ファイルを確認または作成

installerは`policygate init`を自動実行します。ソースからbuildした場合やGo経由でinstallした場合は、自分で実行してください。

```bash
policygate init
```

既定では`~/.policygate/config.yaml`を作成し、既存ファイルは変更しません。別の場所へ作成する場合は、実行前に`POLICYGATE_CONFIG`を指定してください。hookへ登録する前に、生成されたpolicyを確認します。

### 3. ホストへ登録

```bash
policygate install-hook --host claude   # ./.claude/settings.local.json
policygate install-hook --host codex    # ~/.codex/config.toml（CODEX_HOMEがあればその下のconfig.toml）
```

`install-hook`は実行中のバイナリの絶対パスを登録します。何度実行しても登録は重複せず、既存設定を保持したまま原子的に更新します。既存ファイルを変更する場合は、先にバックアップを作成します。

Claude Codeの既定の登録先は`.claude/settings.local.json`です。登録内容には端末固有の絶対パスが含まれるため、共有・コミットされる`.claude/settings.json`には書き込みません。すべてのプロジェクトで使う場合は`--user`を指定してください。

```bash
policygate install-hook --host claude --user
```

Codexの登録先は、環境変数`CODEX_HOME`が設定されていればその下の`config.toml`、なければ`~/.codex/config.toml`です。Codexと同じく、`CODEX_HOME`が存在するディレクトリでない場合はエラーになります。

Codexでは、登録後に`/hooks`を実行し、表示された定義を確認してtrustしてください。未trustまたは変更後のhookは実行されません。

以前にCodexへ登録した場合も、`policygate install-hook --host codex`を再実行し、`/hooks`で更新後の定義をtrustしてください。初回登録で`--config`や`--path`を指定した場合は、同じ引数を渡してください。手動で設定した場合は[設定例](configs/codex-config.example.toml)に合わせてmatcherを更新します。

### 4. 動作を確認

```bash
policygate check-config
policygate doctor
policygate evaluate --host codex --command 'rm -rf /'
```

`evaluate`は文字列を判定するだけで、指定したコマンドを実行しません。

## 判定の仕組み

PolicyApprovalGateは次の順でコマンドを確認します。

1. denyルール
2. シェル構文の解析
3. 保護ブランチへのpush
4. askルール
5. パス範囲、機微パス、保護パス
6. allowルールによる監査上の分類
7. `unknown.action`または`parse_error.action`

明示的なdenyが最優先です。allowルールは監査ログ上の分類にだけ使われ、ホスト側の承認を省略しません。どのルールにも一致しない操作は、既定ではホスト本来の承認フローへ委ねます。

### ファイル操作ツールとapply_patch

Claude CodeのRead / Write / Editには、コマンド文字列ではなくファイルパスが渡されます。PolicyApprovalGateは、これらのツールに**パスに関するポリシーだけ**を適用します（`sensitive_paths`、`protected_paths`、`path_scope`、および自己保護）。コマンド用の`deny` / `ask` / `allow`ルールと`unknown.action`は適用しません。ファイル名をコマンド用の正規表現と照合すると、意図しない一致や、通常のファイル操作に対する過剰な確認が発生するためです。

Codexの`apply_patch`は、独立したファイル編集ツールとしてパッチ本文をhookへ渡します。PolicyApprovalGateは、`*** Add File:` / `*** Update File:` / `*** Delete File:` / `*** Move to:`から対象パスを抽出し、Claude Codeのファイル操作と同じパスポリシーを適用します。移動は元のパスの削除と移動先への書き込みとして扱います。監査ログにはパッチ本文を含めず、対象パスを`audit.command_mode`に従って記録します。

`Bash`経由の`apply_patch`には、引き続きシェルコマンドのルールとパスポリシーを適用します。heredocのようにパッチ本文がコマンド文字列に含まれていれば対象パスを検査できます。別ファイルからのリダイレクトや動的生成などで対象パスがフックの入力に含まれない場合、そのパスは検査できません。

シェル経由のパッチでは、`$`やバッククォートを含むパスは不定なパスとして扱います。独立した`apply_patch`の入力では、これらの文字をファイル名の一部として扱います。

パスポリシーの判定はシェル経由の操作と共通です。たとえば、`cat ~/.ssh/id_rsa`が機微パスとして確認を求める設定なら、Claude CodeのReadで同じファイルを開く場合も確認を求めます。

### ホストごとの違い

| PolicyApprovalGateの判定 | Claude Code | Codex CLI |
| --- | --- | --- |
| `deny` | 拒否 | 拒否 |
| `ask` | ユーザーへ確認 | `deny`へ変換 |
| 判定なし | 通常の承認フローへ委譲 | 通常の承認フローへ委譲 |

CodexのPreToolUse hookは単独の`ask`に対応していないため、`--host codex`では安全側に倒して`deny`へ変換します。`--host`を省略した場合もClaude以外として扱います。Claude Codeで使う場合は、必ず`--host claude`を指定してください。

## 設定

組み込み設定の全項目と既定値は[internal/rules/default.yaml](internal/rules/default.yaml)にあります。

| セクション | 用途 |
| --- | --- |
| `config_version` | 設定スキーマのバージョン |
| `mode` | `enforce`または判定だけを記録する`observe` |
| `deny` | コマンドをGo RE2正規表現で照合して拒否 |
| `ask` | Claude Codeでは確認を求め、Codexでは拒否 |
| `allow` | 既知の低リスクコマンドとして監査上分類 |
| `protected_branches` | 保護ブランチへのpushを制御 |
| `path_scope` | プロジェクト外のread / write / deleteと、プロジェクト内として扱う追加ディレクトリを制御 |
| `sensitive_paths` | `.env`、SSH鍵、認証情報などを保護 |
| `protected_paths` | 設定やhook登録へのwrite / deleteを拒否 |
| `unknown` | どのルールにも一致しない場合の動作 |
| `parse_error` | シェル構文を解析できない場合の動作 |
| `audit` | 監査ログの保存先、記録方法、ローテーション |

`unknown.action`と`parse_error.action`には`defer`、`ask`、`deny`を指定できます。

```yaml
unknown:
  action: ask

parse_error:
  action: ask
```

この設定はClaude Codeでは確認画面を表示しますが、Codexでは対象を拒否します。たとえば`unknown.action: ask`をCodexで使うと、どのルールにも一致しない通常のビルドコマンドまで拒否されます。`check-config`と`doctor`は、この組み合わせを検出して警告します。

### プロジェクト外の特定ディレクトリを許可する

`path_scope.extra_roots`に一致したパスは、プロジェクト内として扱います。Claude Codeがセッションごとに作るscratchpadのように、プロジェクト外でも書き込みを確認なしにしたいディレクトリに使います。

```yaml
path_scope:
  extra_roots:
    - pattern: '^/private/tmp/claude-\d+/[^/]+/[^/]+/scratchpad(/|$)'
      reason: "Claude Code session scratchpad"
```

- パターンは、`~`、`..`、symlinkをすべて解決した後の絶対パスと照合します。macOSの`/tmp`は`/private/tmp`へ解決されます。区切り文字はWindowsでも`/`です
- 解決できないパス（`$VAR`などを含むもの）は一致しません
- 対象を広げすぎないよう、`^`で始まり`(/|$)`で終わる形で書いてください。空のパターンは設定エラーです
- 広がるのはプロジェクトの範囲だけです。`sensitive_paths`、`protected_paths`、自己保護はextra roots内でもそのまま適用されます

### ホストごとに設定を分ける

Claude CodeとCodexで異なる動作が必要な場合は、別々の設定ファイルを登録できます。

```bash
policygate install-hook --host claude --config /absolute/path/.policygate/claude.yaml
policygate install-hook --host codex  --config /absolute/path/.policygate/codex.yaml
```

`--config`には絶対パスを指定してください。指定した設定を読み込めない場合、`enforce`モードは対象のシェル呼び出しを拒否します。登録前に各ファイルを検証できます。

```bash
policygate check-config --config /absolute/path/.policygate/codex.yaml
```

`POLICYGATE_CONFIG`環境変数も利用できますが、`--config`が優先されます。フックごとに設定を分ける用途では`--config`を推奨します。

> [!WARNING]
> Windowsには`/usr/bin/env`がないため、`/usr/bin/env POLICYGATE_CONFIG=... policygate`の形を使わないでください。
>
> hookを起動できなくてもtool callが続行される場合があります。Codex CLI 0.147.0 / Windows 11での実測では、PolicyApprovalGateの監査ログが作られないままコマンドが実行されました。
>
> `install-hook --config`を使うと、意図した設定でPolicyApprovalGateを直接起動できます。

設定ファイルは、既定の`protected_paths`で保護される`.policygate`ディレクトリ内へ置くことを推奨します。別の場所へ置く場合は、そのパスを`protected_paths.patterns`へ追加してください。

### 既存設定を更新する

設定ファイルとhook登録は自動更新されません。アップグレード後は、ルールと登録の両方を更新してください。

```bash
policygate init --upgrade
policygate install-hook --host claude   # --userで登録した場合は今回も--userを付ける
policygate doctor
```

`init --upgrade`は、既存ファイルと同じディレクトリに`config.yaml.bak.*`を作成してから原子的に置き換えます。

ユーザー設定の`deny`、`ask`、`allow`、`sensitive_paths.patterns`、`protected_paths.patterns`は、組み込みリストへ自動追加されるのではなく、リスト全体を置き換えます。`--upgrade`は不足している組み込みルールを追加し、その内容を警告として表示します。意図的に削除したルールが戻ることもあるため、警告を確認してください。

## パス判定

POSIXシェルでは`mvdan.cc/sh`を使って構文を解析し、対応コマンドの引数をread / write / deleteへ分類します。主に次のケースを扱います。

- `cd /tmp && rm -rf target`のような先行`cd`
- プロジェクト内から外部を指す既存symlink
- `ln -s /outside escape && ...`のように同じチェーン内で作るsymlink
- `ln -s SRC EXISTING_DIR`、`ln -s -t DIR SRC`の配置先
- `cp -t DIR SRC`、`install --target-directory=DIR SRC`の書き込み先
- `env`、`command`、`nohup`などの透過wrapper
- スペースを含む引用符付きパス
- pipeline、subshell、条件分岐、バックグラウンド、ループ内の`cd`

変数を展開しないと決まらないパスや`cd -`などは、不定なパスとして安全側に判定します。未対応コマンドはパスアクセスを生成せず、ほかのルールまたは`unknown.action`へ進みます。

### 大文字小文字

`deny`、`ask`、`allow`、`sensitive_paths`、`protected_paths`の照合は、すべてのOSで大文字小文字を区別しません。既定のmacOSやWindowsのように大文字小文字を区別しないファイルシステムで、`.ENV`や`RM`といった表記による回避を防ぐためです。

Linuxなど大文字小文字を区別する環境では、別のファイルやプログラムを過剰に検出する可能性があります。

プロジェクト内外の判定だけは扱いが異なり、プロジェクトのルートがあるファイルシステムを実際に調べて決めます。ルートの最後の要素の大文字と小文字を入れ替えた名前が同じディレクトリを指せば、大文字小文字を区別せずに比較します。存在しなければ区別して比較します。大文字小文字を区別するファイルシステムでこれを無視すると、`/Users/u/Project`に対して`/Users/u/project`のような別のディレクトリまでプロジェクト内として扱ってしまうためです。OSだけでは判断できない場合（macOSの大文字小文字を区別するボリューム、Linuxのcasefoldディレクトリやネットワーク共有など）にも対応できます。

ルートにアクセスできない場合や、最後の要素に英字がない場合（`/srv/2024`など）は調べられないため、OSの既定に従います。macOSとWindowsでは区別せず、それ以外では区別します。

## WindowsとPowerShell

Windowsではホストごとにシェルの扱いが異なります。

- Codex CLIはPowerShellコマンドでも`tool_name: "Bash"`として送信します
- Claude Codeは`PowerShell`ツールを持つため、登録時に`Bash`と`PowerShell`の両方を対象にします

PolicyApprovalGateはホスト、ツール名、OSから方言を判定します。判定結果は`doctor`と監査ログの`dialect`で確認でき、`POLICYGATE_SHELL=posix|powershell`で上書きできます。

PowerShellは完全な構文解析ではなく、cmdletとパラメータをトークン化してパスを抽出します。

| 機能 | POSIX | PowerShell |
| --- | --- | --- |
| `deny` / `ask` / `allow` | 対応 | 対応 |
| `path_scope` / `sensitive_paths` / `protected_paths` | 対応 | 抽出できたパスに対応 |
| `cd`追跡 | 対応 | 非対応。後続の相対パスを不定として扱う |
| symlink解決 | 対応 | 非対応 |

PowerShellでは、`-Path`、`-LiteralPath`、`-Destination`、位置指定引数、一般的なalias、カンマ区切り配列を扱います。一方、次のような対象は正確に特定できません。

- pipelineから渡される削除対象
- 変数、部分式、文字列連結で作られるパス
- `Set-Location`後の相対パス
- wildcardが展開された後の実際のパス
- バッククォートによる難読化

抽出できなかった操作は`unknown.unanalyzed_action`または`parse_error.unanalyzed_action`に従います。既定値は`ask`です。

Codex on Windowsでは`ask`が`deny`へ変換されるため、既定のままでは通常の操作まで拒否される場合があります。必要に応じてCodex専用の設定ファイルを作り、次のように変更してください。

```yaml
unknown:
  unanalyzed_action: defer
parse_error:
  unanalyzed_action: defer
```

この場合も、テキストルールと、PowerShellのトークン解析で抽出できたパスに対するポリシーは引き続き適用されます。

### Windowsのパス表記

パスポリシーは`/`区切りのパスに対して照合します。PowerShellのコマンドから抽出したパスは、照合の前に次のように正規化します。この正規化は、PolicyApprovalGateを実行しているOSに関係なく行います。

- `\`を`/`に置き換えます
- `$env:USERPROFILE`、`$HOME`、`%USERPROFILE%`、`%HOMEPATH%`で始まるパスは、ホームディレクトリ（`~`）以下のパスとして扱います
- `\\?\C:\...`や`\\?\UNC\server\share\...`のような拡張長パスの接頭辞を取り除きます
- `C:.env`のようなドライブ相対パスは、ドライブごとのカレントディレクトリが分からないため不定なパスとして扱います。`C:`の後ろの名前は`sensitive_paths`などと照合します

プロジェクト内外の判定では、パスの解決に実行OSの規則を使います。たとえば、正規化後の`C:/temp/note.txt`はWindowsでは絶対パスとして扱いますが、macOSやLinuxではカレントディレクトリからの相対パスとして扱います。`\\server\share\...`のようなUNCパスは、正規化後に`//`で始まるため、どのOSでも絶対パスとして扱います。

Win32はファイルを開く前に名前の末尾のドットと空白を取り除き、`名前:ストリーム名`を同じファイルの代替データストリーム（ADS）として扱います。そのため、`.env.`、`.env `、`.env:hidden`はいずれも`.env`として照合します。PowerShellから抽出したパスには常にこの処理を行います。POSIXシェルのコマンドやClaude CodeのRead / Write / Editに含まれるパスには、PolicyApprovalGateがWindows上で動いている場合だけ行います。

### PowerShell向けの組み込みdenyルール

組み込みの`deny`には、PowerShellとcmd.exe向けのルールがあります。Codex on WindowsはPowerShellのコマンドも`Bash`として送るため、これらのルールは方言やOSに関係なくすべてのコマンドに適用します。たとえば、POSIXシェルの`rmdir ~`も拒否されます。

取り消しが難しい操作や、システムの安全性に影響する操作を中心に、次のようなコマンドを拒否します。

| 対象 | 例 |
| --- | --- |
| ドライブのルートやユーザープロファイルの削除 | `Remove-Item C:\`、`rm $env:USERPROFILE`、`Remove-Item ~`、`rd /s C:\` |
| ディスクの初期化やパーティションの変更 | `Format-Volume`、`Clear-Disk`、`Initialize-Disk`、`diskpart` |
| 電源操作 | `Stop-Computer`、`Restart-Computer` |
| ダウンロードした内容の直接実行 | `iwr ... \| iex`、`irm ... \| Invoke-Expression` |
| シャドウコピーやバックアップカタログの削除 | `vssadmin delete ...`、`wbadmin delete ...` |
| ブート構成の変更 | `bcdedit` |
| 実行ポリシーの無効化 | `Set-ExecutionPolicy Bypass`、`Set-ExecutionPolicy Unrestricted` |
| Microsoft Defenderの設定変更 | `Set-MpPreference`、`Add-MpPreference`、`Remove-MpPreference` |
| レジストリの強制削除やハイブのルートの削除 | `reg delete HKLM\... /f`、`Remove-Item HKCU:\` |
| ドライブ全体の所有権の取得や再帰的なフルコントロールの付与 | `takeown /f C:\ /r`、`icacls .\build /grant Everyone:F /T` |
| エンコードされたコマンド | `powershell -EncodedCommand ...`（`-e`、`-ec`、`-enc`も含む） |
| インタプリタ経由でのPolicyApprovalGateやhook設定へのアクセス | `powershell`、`pwsh`、`cmd`のコマンドラインに`.policygate`や`.claude\settings.json`などを含むもの |

- 削除のルールは、`-Recurse`の有無に関係なく、対象がドライブのルートかユーザープロファイルであれば拒否します。PowerShellはパラメータ名を省略して書けるため（`-Recurse`は`-r`でも通ります）、スイッチの有無では判定しません。
- Defenderの設定変更は、どの設定を変えるかに関係なく拒否します。`Set-MpPreference`のパラメータは多く、省略形も使えるため、危険なものだけを列挙できないからです。
- エンコードされたコマンドは中身を解析できないため、常に拒否します。
- `.env`やSSH鍵などの機微ファイルは、denyルールではなく、抽出したパスに対する`sensitive_paths`で保護します。
- これらは書き方を照合するルールです。変数や文字列の連結で組み立てたコマンドは検出できない場合があります。

## 監査ログ

既定では`~/.policygate/log/audit.log`へJSON Lines形式で記録します。

- 各レコードには、判定の根拠となったホスト（`--host` / `POLICYGATE_HOST`）が`host`フィールドで記録されます（`claude` / `codex` など。宣言がなければ空）
- 新規ディレクトリは`0700`、新規ログファイルは`0600`
- 既存ディレクトリの権限は変更しない
- symlink、FIFO、デバイスなどの非通常ファイルを拒否
- symlinkを辿らずに最終ログファイルをopen
- プロセス間ロックで並行書き込みとローテーションを直列化
- `max_bytes` / `max_files`でローテーション
- `command_mode`: `redacted` / `full` / `hash` / `none`

`redacted`は一般的なtoken代入、Authorizationヘッダー、URL userinfo、curl Basic認証、MySQL / MariaDBのpasswordフラグをマスクします。ただし完全ではなく、通常の文字列を過剰に隠す場合もあります。コマンド本文が不要なら`hash`または`none`を使用してください。

## CLIリファレンス

| コマンド                                             | 用途 |
|------------------------------------------------------| --- |
| `policygate install-hook --host (claude or codex)`   | PreToolUse hookとして登録 |
| `policygate uninstall-hook --host (claude or codex)` | policygateの登録だけを解除 |
| `policygate check-config`                            | 設定のスキーマと値を検証 |
| `policygate doctor`                                  | バージョン、OS、設定、登録、方言、自己保護を診断 |
| `policygate evaluate --command CMD`                  | コマンドを実行せずに判定 |
| `policygate evaluate --tool apply_patch --command PATCH` | パッチを適用せずにパスポリシーを判定 |
| `policygate evaluate --tool Read\|Write\|Edit --file-path PATH` | ファイル操作を行わずにパスポリシーを判定 |
| `policygate observe`                                 | 拒否せず、判定と監査記録だけを実行 |
| `policygate version`                                 | バージョンを表示 |
| `policygate help`                                    | ヘルプを表示 |

hook登録では次のフラグを利用できます。

| フラグ | 対象 | 用途 |
| --- | --- | --- |
| `--user` | 登録・解除 | Claude Codeのユーザー設定を対象にする |
| `--path PATH` | 登録・解除 | 登録先ファイルを指定 |
| `--config PATH` | 登録 | 登録するコマンドへ設定ファイルの絶対パスを追加 |
| `--dry-run` | 登録・解除 | ファイルを書き換えず、結果だけを表示 |

手動登録用の完全な例は[Claude Code設定例](configs/claude-code.settings.example.json)と[Codex設定例](configs/codex-config.example.toml)にあります。Windowsのパスは`D:/bin/policygate.exe`のようにフォワードスラッシュで記述してください。

引数なしで実行するとhookモードになり、標準入力からPreToolUse JSONを1件読み取ります。標準入力が端末の場合は入力を待たず、使い方を表示してexit code 2で終了します。未知のサブコマンドやフラグも同様にexit code 2です。

## 非目標

PolicyApprovalGateは、次の用途を意図していません。

- **サンドボックスや権限モデルの代替** — PolicyApprovalGateは、これらの仕組みを補完するためのものです。単独で最後の防御線として使用することは想定していません。
- **AIやLLMを使った判定** — すべての判定を決定論的なルールに基づいて行い、同じ入力には常に同じ結果を返します。また、判定根拠を後から検証できることを重視しています。
- **シェルの完全なエミュレーション** — コマンドを実行せずに判定するため、実行時に初めて確定する値は設計上扱えません。
- **難読化されたコマンドの完全な検出** — あらゆる意図的な回避を防ぐものではなく、誤操作やリスクの見落としを減らすことを目的としています。
- **ネットワーク通信の監視** — コマンドが発行された時点の内容だけを検査します。
- **すべてのツール呼び出しの検査** — 検査するのは両ホストのシェルコマンド（`apply_patch`を含む）と、Claude CodeのRead / Write / Editです。それ以外のツールは対象外で、対応範囲は実測で確認できたものだけを広げます。

## 制限事項

非目標と異なり、次は現時点の実装上の制約です。

- 限定的な構文解析のため、変数、コマンド置換、未対応構文によって実行時に生成されるコマンドやパスは確定できません。
- PowerShellのpipeline、wildcard展開、`Set-Location`後の相対パスは完全には追跡できません。詳しくは「[WindowsとPowerShell](#windowsとpowershell)」を参照してください。
- `apply_patch`の変更対象が別ファイルや動的な入力にだけ含まれ、hookへ届くコマンド文字列に現れない場合、そのパスは検査できません。
- Git aliasは解決しません。保護ブランチを強制する場合は、リモート側のbranch protectionも使用してください。
- pipeline、subshell、条件分岐の完全な実行意味論はモデル化しません。
- 同じチェーン内で新しく作る通常ディレクトリは解析時点に存在しないため、後続の`cd`を失敗とみなす場合があります。
- 明示した設定ファイルが不正な場合はdenyを返しますが、hook入力、出力、監査ログ自体の障害では常にホスト判定を置き換えられるとは限りません。
- 組み込みルールは出発点です。利用環境に合わせて調整してください。

## 開発

開発環境の準備、必須チェック、ルール提案、fuzz seed、Pull Requestの手順は[CONTRIBUTING.ja.md](CONTRIBUTING.ja.md)を参照してください。

Lint設定は[.golangci.yml](.golangci.yml)、CIは[.github/workflows/ci.yml](.github/workflows/ci.yml)にあります。GitHub Actionsはtagではなくcommit SHAで固定しています。

`v*`タグをpushすると[release workflow](.github/workflows/release.yml)がdarwin / linux / windows向けのamd64・arm64バイナリと`SHA256SUMS`を生成し、GitHub Releaseのdraftを作成します。メンテナーがdraftを確認して手動で公開します。リリースの判断基準と手順は[CONTRIBUTING.ja.md](CONTRIBUTING.ja.md#リリース)を参照してください。

脆弱性の非公開報告手順は[SECURITY.md](SECURITY.md)を参照してください。

## ライセンス

[MIT License](LICENSE)
