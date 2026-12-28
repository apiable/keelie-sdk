# frozen_string_literal: true

require_relative "support"
require "rack/mock_request"
require "timeout"

# A caller with nothing left to spend is refused inside the Provider's process.
class StopTest < Minitest::Test
  include Support

  BILLING = "https://portal.example.test/billing"
  COST = 10

  # keelie's ledger for the Consumers of one Provider, served without a network.
  class Ledger
    attr_accessor :balance, :clients, :limited_by, :down, :old, :on_report
    attr_reader :checks, :reports

    def initialize
      @balance = { "sub-1" => 30 }
      @clients = { "client-1" => "sub-1", "client-2" => "sub-1" }
      @limited_by = "credits"
      @checks = []
      @reports = 0
      @down = false
      # A keelie from before the stop answers 404 to a check, and no standings in a report.
      @old = false
    end

    def call(_method, path, body:, headers:)
      raise Errno::ECONNREFUSED, "keelie down" if @down

      sent = JSON.parse(body)
      if path == Keelie::UsageReporter::STANDINGS_PATH
        @checks << sent["callers"]
        return Keelie::Response.new(404, {}, "") if @old

        named = sent["callers"]
      else
        raise ArgumentError, path unless path == Keelie::UsageReporter::PATH && headers.key?("Idempotency-Key")

        @reports += 1
        @on_report&.call
        named = sent["events"]
        named.each do |event|
          subscription = @clients[event["client_id"]]
          @balance[subscription] -= event["credits"].to_i if @balance[subscription]
        end
        return Keelie::Response.new(200, {}, '{"accepted":1,"duplicates":0}') if @old
      end
      standings = named.map { _1["client_id"] }.uniq.filter_map { |client| standing(client) }
      Keelie::Response.new(200, {}, JSON.generate({ "standings" => standings }))
    end

    def standing(client)
      subscription = @clients[client] or return
      left = @balance[subscription]
      { "client_id" => client, "consumer_id" => nil, "subscription_id" => subscription,
        "credits_left" => left && [left, 0].max.to_s, "limited_by" => left && @limited_by }
    end
  end

  def setup
    @pair = key_pair("key-1")
    @verifier = Keelie::TokenVerifier.new(ISSUER, RESOURCE, ORG_ID,
                                          keys: Keelie::SigningKeys.new(ISSUER, http: FakeIssuer.new(@pair)))
    @metadata = Keelie::ProtectedResourceMetadata.new(RESOURCE, ISSUER)
    @keelie = Ledger.new
    @served = 0
    @reporters = []
  end

  def teardown = @reporters.each(&:close)

  def reporter(interval)
    Keelie::UsageReporter.new(@keelie, flush_interval_seconds: interval).tap { @reporters << _1 }
  end

  # The Provider's API behind the guard. Each call that runs is reported, at its end.
  def api(reporter, guarded: true)
    options = guarded ? { reporter: reporter, billing_url: BILLING } : {}
    app = lambda do |env|
      @served += 1
      claims = env["keelie.claims"]
      reporter.record(claims.azp, "GET /v1/sun", credits: COST, consumer_id: claims.consumer_id)
      [200, {}, ["sun"]]
    end
    Rack::MockRequest.new(Keelie::Rack::TokenGuard.new(app, verifier: @verifier, metadata: @metadata, **options))
  end

  def get(api, token: nil, method: "GET", **claims)
    token ||= sign(@pair, { "azp" => "client-1" }.merge(claims.transform_keys(&:to_s)))
    api.request(method, "/v1/sun", "HTTP_AUTHORIZATION" => "Bearer #{token}")
  end

  # The first call, and keelie's answer to the check it starts.
  def met(api, **claims)
    checks = @keelie.checks.size
    assert_equal 200, get(api, **claims).status
    wait_until { @keelie.checks.size > checks }
    sleep 0.02
  end

  def test_a_burst_stops_at_zero_with_no_report_between
    @keelie.balance["sub-1"] = 100
    # The interval never ends in this test: only the countdown can stop the calls.
    api = api(reporter(60))
    met(api)

    answers = Array.new(50) { get(api).status }

    assert_equal ([200] * 9) + ([402] * 41), answers
    # The call that took the last credits is reported at once, for the top-up to start.
    wait_until { @keelie.reports == 1 }
    assert_equal 0, @keelie.balance["sub-1"]
  end

  { "credits" => "credits left", "spend_limit" => "limit", "subscription_inactive" => "active" }.each do |by, word|
    define_method(:"test_the_refusal_says_why_and_where_to_pay_#{by}") do
      @keelie.balance["sub-1"] = 0
      @keelie.limited_by = by
      capture_log do |lines|
        api = api(reporter(60))
        met(api)

        refused = get(api)

        assert_equal 402, refused.status
        assert_equal "application/problem+json", refused["content-type"]
        assert_equal "no-store", refused["cache-control"]
        body = JSON.parse(refused.body)
        assert_includes body.delete("detail"), word
        assert_equal({ "title" => "Payment required", "status" => 402, "reason" => by, "billing_url" => BILLING }, body)
        head = get(api, method: "HEAD")
        assert_equal [402, ""], [head.status, head.body]
        assert_equal 1, @served
        assert_includes lines, "apiable.caller_stopped reason=#{by} client_id=client-1"
      end
    end
  end

  def test_a_revoked_credential_gets_the_answer_of_a_bad_token
    @keelie.balance["sub-1"] = 0
    @keelie.limited_by = "credential_revoked"
    api = api(reporter(60))
    met(api)

    revoked = get(api)
    bad = get(api, token: "not-a-token")

    assert_equal [401, ""], [revoked.status, revoked.body]
    assert_equal bad.headers.to_h, revoked.headers.to_h
  end

  def test_a_top_up_lets_the_caller_back_in_with_no_call_between
    @keelie.balance["sub-1"] = 0
    api = api(reporter(0.05))
    met(api)
    wait_until { @keelie.reports == 1 }
    assert_equal 402, get(api).status

    @keelie.balance["sub-1"] = 100
    seen = @keelie.checks.size
    wait_until { @keelie.checks.size > seen }
    sleep 0.02

    assert_equal 200, get(api).status
  end

  def test_an_outage_stops_nobody_and_is_logged
    @keelie.down = true
    capture_log do
      api = api(reporter(0.02))
      10.times do
        assert_equal 200, get(api).status
        sleep 0.02
      end
      @reporters.each(&:close)
    end
  end

  def test_an_older_keelie_stops_nobody_and_still_gets_full_batches
    @keelie.old = true
    capture_log do |lines|
      api = api(reporter(60))
      met(api)

      assert_equal [200] * 60, Array.new(60) { get(api).status }

      # 50 events fill a batch. The failed check does not hold it back until the interval.
      wait_until { @keelie.reports >= 1 }
      assert_equal ["apiable.standings_not_read callers=1 status=404"], lines.grep(/standings_not_read/)
    end
  end

  def test_a_caller_with_no_limit_is_never_stopped
    @keelie.balance["sub-1"] = nil
    api = api(reporter(0.02))
    30.times do
      assert_equal 200, get(api).status
      sleep 0.003
    end
  end

  def test_a_guard_without_the_reporter_stops_nobody
    @keelie.balance["sub-1"] = 0
    api = api(reporter(60), guarded: false)
    assert_equal [200] * 3, Array.new(3) { get(api).status }
  end

  def test_new_callers_are_asked_about_at_once_and_together
    @keelie.balance["sub-1"] = nil
    @keelie.clients = Array.new(40) { |n| ["client-#{n}", "sub-1"] }.to_h
    api = api(reporter(60))
    40.times { |n| get(api, azp: "client-#{n}") }
    wait_until { @keelie.checks.flatten.size == 40 }
    assert_operator @keelie.checks.size, :<=, 4
  end

  def test_a_busy_process_still_asks_about_its_stopped_callers
    @keelie.clients["busy"] = "sub-2"
    @keelie.balance = { "sub-1" => 0, "sub-2" => nil }
    reporter = reporter(0.05)
    # Another caller's event comes in during every report, so the buffer is never empty.
    @keelie.on_report = -> { reporter.record("busy", "GET /moon", credits: COST) }
    api = api(reporter)
    met(api)
    wait_until { @keelie.reports >= 3 }
    assert_equal 402, get(api).status

    @keelie.balance["sub-1"] = 100
    sleep 0.2

    assert_equal 200, get(api).status
    # One report for each interval, and not one for each event.
    assert_operator @keelie.reports, :<, 20
  end

  def test_a_token_for_a_person_is_asked_about_with_its_consumer
    met(api(reporter(60)), consumer_id: CONSUMER)
    assert_equal [[{ "client_id" => "client-1", "consumer_id" => CONSUMER }]], @keelie.checks
  end

  def test_the_child_of_a_fork_asks_for_itself
    skip "no fork here" unless Process.respond_to?(:fork)

    @keelie.balance["sub-1"] = 0
    reporter = reporter(60)
    api = api(reporter)
    met(api)
    assert_equal 402, get(api).status
    pid = fork do
      # The parent's thread is not in the child, and neither is what it heard.
      first = get(api).status
      checks = @keelie.checks.size
      wait_until { @keelie.checks.size > checks || get(api).status == 402 }
      exit!(first == 200 && get(api).status == 402 ? 0 : 1)
    end
    _, status = Timeout.timeout(10) { Process.wait2(pid) }
    assert_predicate status, :success?
  end

  def test_an_mcp_tool_call_is_refused_and_the_rest_passes
    @keelie.balance["sub-1"] = 0
    guard = Keelie::Rack::McpGuard.new(->(_env) { [202, {}, []] }, verifier: @verifier, metadata: @metadata,
                                                                   tools: { "get_order" => "orders:read", "admin" => "admin" },
                                                                   reporter: reporter(60), billing_url: BILLING)
    app = Rack::MockRequest.new(guard)
    token = sign(@pair, "azp" => "client-1")
    post = lambda do |method, name = "get_order"|
      body = JSON.generate({ jsonrpc: "2.0", id: 7, method: method, params: { name: name } })
      app.post("/v1", "HTTP_AUTHORIZATION" => "Bearer #{token}", input: body)
    end

    assert_equal 202, post.call("tools/list").status
    wait_until { @keelie.checks.size == 1 }
    sleep 0.02

    refused = post.call("tools/call")
    assert_equal 402, refused.status
    assert_equal({ "jsonrpc" => "2.0", "id" => 7, "error" => {
                   "code" => -31_002, "message" => "There are no credits left. Buy credits, then try again.",
                   "data" => { "reason" => "credits", "billing_url" => BILLING }
                 } }, JSON.parse(refused.body))
    assert_equal 202, post.call("tools/list").status
    # The scope comes first: credits do not help a caller that may not use the tool.
    unscoped = JSON.parse(post.call("tools/call", "admin").body)
    assert_equal({ "code" => -31_001, "message" => "Insufficient scope" }, unscoped["error"])
  end
end

class StandingsTest < Minitest::Test
  ONE = ["client-1", nil].freeze
  TWO = ["client-2", nil].freeze
  TEN = Keelie::Standings.millionths("10")

  def setup = @standings = Keelie::Standings.new

  def answer(left, client: "client-1", subscription: "sub-1", by: "credits")
    { "standings" => [{ "client_id" => client, "consumer_id" => nil, "subscription_id" => subscription,
                        "credits_left" => left, "limited_by" => by }] }
  end

  def reason(caller, now = 0) = @standings.stopped(caller, now).first

  # Both callers of one subscription, with 20 credits.
  def both
    [ONE, TWO].each do |caller|
      @standings.stopped(caller, 0)
      @standings.read(answer("20", client: caller.first), 0, [caller])
    end
  end

  def test_credits_keelie_has_not_seen_are_not_given_back
    @standings.stopped(ONE, 0)
    3.times { @standings.spend(ONE, TEN, 0) }

    # keelie has the first event only.
    @standings.settle(ONE, TEN)
    @standings.read(answer("20"), 1)
    assert_equal [:credits, false], @standings.stopped(ONE, 1)

    @standings.settle(ONE, TEN * 2)
    @standings.read(answer("0.000001"), 2)
    assert_equal [nil, false], @standings.stopped(ONE, 2)
  end

  def test_callers_of_one_subscription_share_its_credits
    both
    refute @standings.spend(ONE, TEN, 0)
    assert @standings.spend(TWO, TEN, 0)
    assert_equal %i[credits credits], [reason(ONE), reason(TWO)]
    # A second subscription has its own. keelie does not have the 10 of this caller yet.
    @standings.read(answer("15", client: "client-2", subscription: "sub-2"), 0)
    assert_equal [:credits, nil], [reason(ONE), reason(TWO)]
  end

  def test_a_revoked_credential_does_not_stop_the_others
    both
    @standings.read(answer("0", by: "credential_revoked"), 0)
    assert_equal [:credential_revoked, nil], [reason(ONE), reason(TWO)]
  end

  def test_a_stop_ends_when_keelie_no_longer_answers
    @standings.stopped(ONE, 0)
    @standings.read(answer("0"), 0, [ONE])
    assert_equal [:credits, true], @standings.stopped(ONE, Keelie::Standings::STOP_SECONDS)
    # The call passes, and keelie is still in question.
    assert_equal [nil, false], @standings.stopped(ONE, Keelie::Standings::STOP_SECONDS + 1)
    assert_equal [ONE], @standings.to_ask(Keelie::Standings::STOP_SECONDS + 1, refused: false)
  end

  def test_who_to_ask_about
    assert_equal [nil, true], @standings.stopped(ONE, 0)
    assert_equal [nil, false], @standings.stopped(ONE, 0)
    assert_equal [ONE], @standings.to_ask(0, refused: false)

    @standings.read(answer("5"), 0, [ONE])
    assert_empty @standings.to_ask(0, refused: true)
    # An old standing, on a call.
    stale = Keelie::Standings::STALE_SECONDS + 1
    @standings.stopped(ONE, stale)
    assert_equal [ONE], @standings.to_ask(stale, refused: false)

    @standings.read(answer("0"), 40, [ONE])
    assert_empty @standings.to_ask(40, refused: false)
    assert_equal [ONE], @standings.to_ask(40, refused: true)
    # Nobody calls any more.
    assert_empty @standings.to_ask(40 + Keelie::Standings::FORGET_SECONDS, refused: true)
  end

  def test_a_caller_keelie_does_not_know_passes
    @standings.stopped(ONE, 0)
    @standings.read(answer("0"), 0, [ONE])
    @standings.read({ "standings" => [] }, 1, [ONE])
    assert_equal [nil, false], @standings.stopped(ONE, 1)
  end

  def test_an_answer_that_is_not_a_standing_stops_nobody
    [nil, [], {}, { "standings" => nil }, { "standings" => {} }, { "standings" => [nil, 3, {}, { "client_id" => 3 }] },
     answer("NaN"), answer("many"), answer("0\n"), answer("0\xFF"), answer(0)].each do |bad|
      @standings = Keelie::Standings.new
      @standings.stopped(ONE, 0)
      @standings.read(bad, 0)
      assert_nil reason(ONE), bad.inspect
    end
  end

  def test_the_number_of_callers_is_bounded
    @standings = Keelie::Standings.new(max_callers: 3)
    10.times do |n|
      caller = ["client-#{n}", nil]
      @standings.stopped(caller, n)
      @standings.read(answer("5", client: caller.first, subscription: "sub-#{n}"), n, [caller])
    end
    assert_equal [3, 3], @standings.size
    assert_equal [nil, false], @standings.stopped(["client-9", nil], 10)
  end

  def test_millionths
    assert_equal 1_250_000, Keelie::Standings.millionths("1.25")
    assert_equal(-1, Keelie::Standings.millionths("-0.000001"))
    ["", "-", ".5", "1.", "1e3", "+1", " 1", "1\n", "١", nil, 1].each { assert_nil Keelie::Standings.millionths(_1) }
  end
end
