# 테스트

## 실행

```bash
cargo test --locked           # 전체 (속성 테스트 포함, 약 13초)
cargo test --locked -- --ignored --skip live_relay --skip manual_   # 느린 스트레스 테스트
node --test web/reprotect-ui.test.cjs   # 프런트엔드 (가짜 DOM)
```

CI의 `ci.yml`이 main에 push할 때마다 Linux에서 포맷·clippy·`cargo test`·JS 테스트를 돌리고, `weekly.yml`이 주 1회 `cargo audit`(Linux)와 느린 테스트(macOS)를 돌립니다. macOS 실행기는 배정에 15분 넘게 걸릴 때가 있어 push 검사에서 뺐습니다. 그래서 일반 테스트는 macOS에서 자동으로 돌지 않습니다.

## 종류

| 종류 | 위치 | 확인하는 것 |
|---|---|---|
| 단위·통합 테스트 | 각 모듈의 `tests`, `src/send_tests.rs`, `src/history/tests.rs` | 기능, 오류 경로, 장애 주입, 과거 형식 호환 |
| 속성 테스트(proptest) | `hex.rs`, `channel.rs`(`properties`), `parser_tests.rs`, `history/tests.rs`(`mutated_backups`) | 아래 참고 |
| 변이 검사 | 저장소에 남기지 않음. 각 수정의 `docs/security-fixes.md` 항목에 결과 기록 | 테스트가 실제로 그 동작을 막는지 |
| 프런트엔드 | `web/reprotect-ui.test.cjs` | 가짜 DOM에서의 화면 상태 |

변이 검사는 "수정을 일부러 망가뜨렸을 때 해당 테스트만 실패하는가"를 손으로 확인한 것입니다. 자동화하지 않았습니다.

## 속성 테스트가 확인하는 것

- **hex**: 모든 바이트열이 왕복하고, 디코드는 정규 형태(소문자·짝수 길이)만 받으며 임의 문자열에도 패닉하지 않습니다.
- **채널**: 임의 길이 메시지가 패딩을 거쳐 왕복하고, **도착 순서가 어떻게 섞여도** 모든 메시지가 한 번씩 순서대로 전달되며, 봉투의 비트 하나를 뒤집으면 메시지가 전달되지 않고, 임의 바이트는 프레임으로 받아들여지지 않습니다.
- **HTTP 요청 머리**: 바이트가 어떻게 쪼개져 도착해도 첫 빈 줄에서 끝나고 결과가 같으며, 한도를 넘으면 거부합니다.
- **초대 코드·접속 코드·릴레이 URL**: 임의 입력과 유효한 코드의 변형이 패닉하지 않고, 받아들인 값은 정규 형태입니다(URL은 정규화가 고정점).
- **백업**: 변형된 ADBACK(비밀번호 유무), ADBACK7 스트림, ADPACK3 묶음은 항상 거부되고, 거부된 묶음은 대화를 남기지 않습니다.

기본 케이스 수는 테스트마다 정해져 있습니다. `PROPTEST_CASES=20000 cargo test parser_tests`처럼 환경 변수로 늘릴 수 있고, 2026-11-23에 파서 테스트(`parser_tests`)와 hex 테스트를 20,000 케이스로 돌려 실패가 없었습니다(약 1분).

## 좋은 테스트

아래 테스트는 일부러 망가뜨린 코드가 아니라 **실제로 있던 버그**에서 실패한 적이 있습니다. 느려도 지우지 말고, 줄일 때는 그 버그를 되살려 여전히 실패하는지 먼저 확인하세요. 목록은 2026-12-25에 CI 실패 기록과 로컬 작업 기록에서 뽑았습니다. 기록이 남지 않은 실패는 빠져 있을 수 있습니다.

- **확인 대기**: `a_user_who_confirms_much_later_than_the_peer_does_not_make_the_peer_time_out`, `both_users_taking_a_long_time_to_confirm_still_connect`
- **메시지 손실·순서**: `a_gap_that_fills_in_time_reports_nothing_lost`, `a_hole_that_never_fills_is_reported_as_lost_messages_after_the_delivered_ones`, `lost_publish_path_and_pending_limit_have_explicit_results_without_sequence_gaps`, `relay_frames_buffer_reordering_and_drop_duplicates`
- **relay와 Tor**: `multi_relay_handshake_session_failover_and_reconnect_use_shared_paths`, `every_socks_connection_uses_credentials_of_its_own`, `socks_connection_offers_username_authentication_so_tor_can_isolate_circuits`, `a_ready_request_with_an_oversized_nonce_does_not_end_the_rendezvous`
- **백업**: `forged_password_only_backup_is_not_imported_by_default`, `a_legacy_backup_that_is_not_a_regular_file_is_refused_before_it_is_read`, `restore_staging_holds_a_signed_message_of_the_largest_accepted_size`
- **기록 되돌림 탐지**: `a_cut_log_is_still_reported_after_the_identity_was_replaced`, `an_old_copy_of_a_log_is_still_reported_after_the_identity_was_replaced`, `an_unreadable_anchor_does_not_stop_a_replacement_and_is_still_reported`, `a_finding_is_kept_until_a_caller_shows_it`, `a_cut_found_during_a_chat_is_reported_there_once_and_then_adopted`, `a_log_cut_while_the_app_was_off_is_not_forgotten_by_a_range_delete`, `a_log_cut_while_the_app_was_off_is_not_forgotten_by_a_restore_merge`, `a_log_cut_while_the_chat_is_open_is_reported_by_the_next_append`
- **성능·동시성**: `chat_page_after_an_append_decrypts_only_the_new_records`, `a_stalled_chat_worker_does_not_freeze_the_rest_of_the_api`
- **연락처**: `a_damaged_record_does_not_block_a_fresh_confirmation_and_is_kept_aside`
- **긴 대화 화면**(JS): `actual UI: a long chat opens at its newest page`, `actual UI: scrolling through a long chat keeps a bounded, unbroken window`, `actual UI: End and sending return a reader of old messages to the newest`, `actual UI: End wins over an older page that is still on its way`, `actual UI: a date divider is added where an older page meets the window`, `actual UI: a page fetched for a cleared transcript is dropped and does not block the next`, `actual UI: the last messages of an ended chat load, also after a failed fetch`, `actual UI: entries missing from the history do not leave the chat empty`

## 하지 않은 것: 커버리지 기반 퍼징

계획에는 `cargo-fuzz` 타깃이 있었지만 **만들지 않았습니다.** 이유:

1. 이 저장소는 바이너리 크레이트만 있고 `lib.rs`가 없어서 `cargo-fuzz` 타깃이 파서를 가져다 쓸 수 없습니다. 쓰려면 `src/lib.rs`로 모듈을 올리는 구조 변경이 먼저 필요합니다.
2. `libFuzzer`는 nightly 툴체인이 필요한데 이 환경에는 stable만 있었습니다.

위의 속성 테스트는 무작위 입력과 변형을 쓰지만 **커버리지 정보로 입력을 진화시키지 않으므로** 깊은 분기까지 닿는다는 보장이 없습니다. "퍼징했다"고 쓸 수 있는 상태가 아닙니다. 다음 단계로 `lib.rs` 분리 후 다음 타깃을 추가하는 것을 권합니다: ADBACK7·ADPACK3 디코더, `read_request_head`, 릴레이 `receive`, `InviteCode::parse`, `load_settings_from_path`.

## 실제 환경 확인 (수동, `--ignored`)

| 시험 | 환경 변수 | 확인하는 것 |
|---|---|---|
| `live_relay_two_party_channel_roundtrip` | `AD_LIVE_CONFIRM_PAUSE_SECS`, `AD_LIVE_NO_KEEPALIVE` | 실제 relay에서의 연결, 긴 확인 대기에서 `keep_alive`의 필요성 |
| `manual_tor_puts_each_connection_on_its_own_circuit` | `AD_TOR_SOCKS`, `AD_TOR_CONTROL`, `AD_TOR_COOKIE` | 실제 Tor에서 연결마다 다른 회로를 쓰는지 |
| `manual_anchor_cost_per_append_and_per_conversation_count` | 없음 | 앵커 갱신이 추가에 더하는 시간 |

결과와 한계는 [security-fixes.md](security-fixes.md)의 SF-012, SF-015, SF-019에 있습니다. 모두 CI에서는 돌지 않습니다(이름이 `manual_`로 시작하거나 `live_relay`라 주간 작업이 건너뜁니다).

## 알려진 한계

- `history/tests.rs`(약 3,900줄)와 `send_tests.rs`(약 2,800줄)는 길고, 긴 시나리오 테스트 일부는 한 함수에 여러 단계가 들어 있습니다.
- 자동 테스트(CI)는 가짜 relay와 가짜 SOCKS 서버만 씁니다. 실제 relay와 Tor는 위 수동 시험으로 한 번씩 확인했고, 서로 다른 기기 두 대는 확인하지 못했습니다.
