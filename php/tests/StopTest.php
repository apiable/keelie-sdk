<?php

declare(strict_types=1);

namespace Keelie\Tests;

use Keelie\Http\Response;
use Keelie\Http\TransportError;
use Keelie\Internal\Json;
use Keelie\Internal\Known;
use Keelie\Internal\Standings;
use Keelie\KeelieClient;
use Keelie\Log;
use Keelie\Middleware\McpGuard;
use Keelie\Middleware\TokenGuard;
use Keelie\ProtectedResourceMetadata;
use Keelie\StopReason;
use Keelie\UsageReporter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** A caller with nothing left to spend is refused inside the Provider's process. */
final class StopTest extends TestCase
{
    private const BILLING = 'https://portal.example.test/billing';
    private const COST = 10;

    private Logs $logs;
    private Clock $clock;
    private Ledger $keelie;

    protected function setUp(): void
    {
        $this->logs = Support::logs();
        $this->clock = new Clock();
        $this->keelie = new Ledger();
    }

    protected function tearDown(): void
    {
        Log::setLogger(null);
    }

    private function reporter(?ArrayCache $cache = null): UsageReporter
    {
        return new UsageReporter($this->keelie, sendAtShutdown: false, cache: $cache, clock: $this->clock->closure());
    }

    /**
     * One call to the Provider's API behind the guard. A call that runs is reported, at its end.
     *
     * @param array<string, mixed> $claims
     */
    private function call(UsageReporter $reporter, array $claims = [], string $method = 'GET', ?string $token = null): ResponseInterface
    {
        $guard = new TokenGuard(
            Support::verifier(),
            new ProtectedResourceMetadata(Support::RESOURCE, Support::ISSUER),
            Support::factory(),
            $reporter,
            self::BILLING,
        );
        $token ??= Support::token($claims);

        return $guard->process(Support::request($method, Support::RESOURCE . '/sun', $token), new Sun($reporter, self::COST));
    }

    /** One call in a worker, which flushes after each response. */
    private function worked(UsageReporter $reporter): int
    {
        $status = $this->call($reporter)->getStatusCode();
        $reporter->flushIfDue();

        return $status;
    }

    /** One request under PHP-FPM: a new process, which shares only the cache. */
    private function fpm(?ArrayCache $cache): int
    {
        $reporter = $this->reporter($cache);
        $status = $this->call($reporter)->getStatusCode();
        $reporter->shutdown();

        return $status;
    }

    public function testABurstStopsAtZeroWithNoReportBetween(): void
    {
        $this->keelie->balance = 100;
        $reporter = $this->reporter();

        // The clock stands still, so no interval ends: only the countdown can stop the calls.
        $answers = array_map(fn (): int => $this->worked($reporter), range(1, 50));

        self::assertSame([...array_fill(0, 10, 200), ...array_fill(0, 40, 402)], $answers);
        // The call that took the last credits is reported at once, for the top-up to start.
        self::assertSame(1, $this->keelie->reports);
        self::assertSame(0, $this->keelie->balance);
        self::assertCount(1, $this->keelie->checks);
    }

    /** @return iterable<string, array{string, string}> */
    public static function reasons(): iterable
    {
        yield 'credits' => ['credits', 'credits left'];
        yield 'spend limit' => ['spend_limit', 'limit'];
        yield 'inactive' => ['subscription_inactive', 'active'];
    }

    #[DataProvider('reasons')]
    public function testTheRefusalSaysWhyAndWhereToPay(string $limitedBy, string $word): void
    {
        $this->keelie->balance = 0;
        $this->keelie->limitedBy = $limitedBy;
        $reporter = $this->reporter();
        self::assertSame(200, $this->worked($reporter));

        $refused = $this->call($reporter);

        self::assertSame(402, $refused->getStatusCode());
        self::assertSame('application/problem+json', $refused->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $refused->getHeaderLine('Cache-Control'));
        $body = json_decode((string) $refused->getBody(), true);
        self::assertStringContainsString($word, $body['detail']);
        unset($body['detail']);
        self::assertSame(
            ['title' => 'Payment required', 'status' => 402, 'reason' => $limitedBy, 'billing_url' => self::BILLING],
            $body,
        );
        $head = $this->call($reporter, method: 'HEAD');
        self::assertSame([402, ''], [$head->getStatusCode(), (string) $head->getBody()]);
        self::assertStringContainsString("info apiable.caller_stopped reason={$limitedBy} client_id=consumer-client", $this->logs->text());
    }

    public function testARevokedCredentialGetsTheAnswerOfABadToken(): void
    {
        $this->keelie->balance = 0;
        $this->keelie->limitedBy = 'credential_revoked';
        $reporter = $this->reporter();
        $this->worked($reporter);

        $revoked = $this->call($reporter);
        $bad = $this->call($reporter, token: 'not-a-token');

        self::assertSame(401, $revoked->getStatusCode());
        self::assertSame('', (string) $revoked->getBody());
        self::assertSame($bad->getHeaders(), $revoked->getHeaders());
    }

    public function testATopUpLetsTheCallerBackInAWorker(): void
    {
        $this->keelie->balance = 0;
        $reporter = $this->reporter();
        $this->worked($reporter);
        self::assertSame(402, $this->worked($reporter));

        $this->keelie->balance = 100;
        self::assertSame(402, $this->worked($reporter), 'the standing is not an interval old');
        $this->clock->now += 5;
        // Any request of the worker brings the answer.
        $reporter->flushIfDue();

        self::assertSame(200, $this->worked($reporter));
    }

    public function testUnderFpmTheProcessesShareTheAnswerThroughTheCache(): void
    {
        $this->keelie->balance = 50;
        $cache = new ArrayCache();

        $answers = array_map(fn (): int => $this->fpm($cache), range(1, 10));

        self::assertSame([...array_fill(0, 5, 200), ...array_fill(0, 5, 402)], $answers);
        self::assertSame(0, $this->keelie->balance);
        // Each report brought the standing: nobody had to be asked about.
        self::assertSame([], $this->keelie->checks);

        // After a top-up, the first call can still be refused. It asks keelie, for the next one.
        $this->keelie->balance = 100;
        $this->clock->now += 5;
        self::assertSame(402, $this->fpm($cache));
        self::assertCount(1, $this->keelie->checks);
        self::assertSame(200, $this->fpm($cache));
    }

    public function testUnderFpmACallThatIsFreeStillAsks(): void
    {
        $this->keelie->balance = 0;
        $cache = new ArrayCache();
        $claims = Support::verifier()->verify(Support::token());

        $first = $this->reporter($cache);
        self::assertNull($first->stopped($claims));
        $first->shutdown();
        self::assertCount(1, $this->keelie->checks);

        self::assertSame(StopReason::Credits, $this->reporter($cache)->stopped($claims));
    }

    public function testUnderFpmWithoutACacheNobodyIsStoppedAndNobodyAsked(): void
    {
        $this->keelie->balance = 0;

        self::assertSame([200, 200, 200], [$this->fpm(null), $this->fpm(null), $this->fpm(null)]);
        self::assertSame([], $this->keelie->checks);
    }

    public function testABrokenCacheStopsNobody(): void
    {
        $this->keelie->balance = 0;
        $cache = new ArrayCache();
        $this->fpm($cache);
        self::assertSame(402, $this->fpm($cache));
        foreach (array_keys($cache->values) as $key) {
            foreach (['junk', [], ['standing' => ['client_id' => 3], 'readAt' => 1.0], ['standing' => [], 'readAt' => 'x']] as $junk) {
                $cache->values[$key] = $junk;
                self::assertNull($this->reporter($cache)->stopped(Support::verifier()->verify(Support::token())));
            }
        }
        // PSR-16 promises 64 characters, of A-Z, a-z, 0-9, _ and the dot.
        foreach (array_keys($cache->values) as $key) {
            self::assertMatchesRegularExpression('/^[A-Za-z0-9_.]{1,64}$/D', $key);
        }
    }

    public function testAnOutageStopsNobodyAndIsLoggedOnce(): void
    {
        $this->keelie->down = true;
        $reporter = $this->reporter();
        for ($n = 0; $n < 10; $n++) {
            self::assertSame(200, $this->worked($reporter));
            $this->clock->now += 6;
        }

        $failed = array_values(array_filter($this->logs->lines, static fn (string $line): bool => str_contains($line, 'standings_not_read')));
        self::assertSame(['warning apiable.standings_not_read callers=1 error=TransportError'], $failed);
    }

    public function testAnOlderKeelieStopsNobodyAndStillGetsItsReports(): void
    {
        $this->keelie->old = true;
        $reporter = $this->reporter();

        $answers = array_map(fn (): int => $this->worked($reporter), range(1, 60));

        self::assertSame(array_fill(0, 60, 200), $answers);
        // 50 events fill a batch. The failed check does not hold it back.
        self::assertSame(1, $this->keelie->reports);
        self::assertCount(1, $this->keelie->checks);
        self::assertStringContainsString('apiable.standings_not_read callers=1 status=404', $this->logs->text());
    }

    public function testUnderFpmAnOlderKeelieIsAskedOnceAnInterval(): void
    {
        $this->keelie->old = true;
        $cache = new ArrayCache();

        self::assertSame([200, 200, 200], [$this->fpm($cache), $this->fpm($cache), $this->fpm($cache)]);

        self::assertCount(1, $this->keelie->checks);
        self::assertSame(3, $this->keelie->reports);
    }

    public function testACallerWithNoLimitIsNeverStopped(): void
    {
        $this->keelie->balance = null;
        $reporter = $this->reporter();
        self::assertSame(array_fill(0, 30, 200), array_map(fn (): int => $this->worked($reporter), range(1, 30)));
    }

    public function testAGuardWithoutTheReporterStopsNobody(): void
    {
        $this->keelie->balance = 0;
        $reporter = $this->reporter();
        $guard = new TokenGuard(Support::verifier(), new ProtectedResourceMetadata(Support::RESOURCE, Support::ISSUER), Support::factory());
        for ($n = 0; $n < 3; $n++) {
            $answer = $guard->process(Support::request('GET', Support::RESOURCE . '/sun', Support::token()), new Sun($reporter, self::COST));
            self::assertSame(200, $answer->getStatusCode());
            $reporter->flushIfDue();
        }
    }

    public function testATokenForAPersonIsAskedAboutWithItsConsumer(): void
    {
        $reporter = $this->reporter();
        $this->call($reporter, ['consumer_id' => Support::CONSUMER_ID]);
        $reporter->flushIfDue();
        self::assertSame([[['client_id' => 'consumer-client', 'consumer_id' => Support::CONSUMER_ID]]], $this->keelie->checks);
    }

    public function testAnMcpToolCallIsRefusedAndTheRestPasses(): void
    {
        $this->keelie->balance = 0;
        $reporter = $this->reporter();
        $guard = new McpGuard(
            Support::verifier(),
            new ProtectedResourceMetadata(Support::RESOURCE, Support::ISSUER),
            Support::factory(),
            Support::factory(),
            ['get_order' => 'orders:read', 'admin' => 'admin'],
            $reporter,
            billingUrl: self::BILLING,
        );
        $post = static fn (string $method, string $name = 'get_order'): ResponseInterface => $guard->process(
            Support::request('POST', Support::RESOURCE, Support::token(), (string) json_encode([
                'jsonrpc' => '2.0', 'id' => 7, 'method' => $method, 'params' => ['name' => $name],
            ])),
            new App(202),
        );

        self::assertSame(202, $post('tools/list')->getStatusCode());
        $reporter->flushIfDue();

        $refused = $post('tools/call');
        self::assertSame(402, $refused->getStatusCode());
        self::assertSame([
            'jsonrpc' => '2.0',
            'id' => 7,
            'error' => [
                'code' => -31002,
                'message' => 'There are no credits left. Buy credits, then try again.',
                'data' => ['reason' => 'credits', 'billing_url' => self::BILLING],
            ],
        ], json_decode((string) $refused->getBody(), true));
        self::assertSame(202, $post('tools/list')->getStatusCode());
        // The scope comes first: credits do not help a caller that may not use the tool.
        $unscoped = json_decode((string) $post('tools/call', 'admin')->getBody(), true);
        self::assertSame(['code' => -31001, 'message' => 'Insufficient scope'], $unscoped['error']);
    }

    // Standings, without a reporter.

    private static function answer(mixed $left, string $client = 'client-1', string $subscription = 'sub-1', string $by = 'credits'): mixed
    {
        return Json::lenient((string) json_encode(['standings' => [[
            'client_id' => $client,
            'consumer_id' => null,
            'subscription_id' => $subscription,
            'credits_left' => $left,
            'limited_by' => $by,
        ]]]));
    }

    /** @return list<string> */
    private static function asked(Standings $standings, float $now, float $refusedFor = 5): array
    {
        return array_map(static fn (Known $known): string => $known->clientId, $standings->toAsk($now, $refusedFor));
    }

    public function testCreditsKeelieHasNotSeenAreNotGivenBack(): void
    {
        $ten = (int) Standings::millionths('10');
        $standings = new Standings();
        $standings->stopped('client-1', null, 0);
        for ($n = 0; $n < 3; $n++) {
            $standings->spend('client-1', null, $ten, 0);
        }
        // keelie has the first event only.
        $standings->settle('client-1', null, $ten);
        $standings->read(self::answer('20'), 1);
        self::assertSame(StopReason::Credits, $standings->stopped('client-1', null, 1));

        $standings->settle('client-1', null, 2 * $ten);
        $standings->read(self::answer('0.000001'), 2);
        self::assertNull($standings->stopped('client-1', null, 2));
    }

    public function testCallersOfOneSubscriptionShareItsCredits(): void
    {
        $ten = (int) Standings::millionths('10');
        $standings = new Standings();
        foreach (['client-1', 'client-2'] as $client) {
            $standings->stopped($client, null, 0);
            $standings->read(self::answer('20', $client), 0);
        }
        self::assertFalse($standings->spend('client-1', null, $ten, 0));
        self::assertTrue($standings->spend('client-2', null, $ten, 0));
        self::assertSame(StopReason::Credits, $standings->stopped('client-1', null, 0));
        self::assertSame(StopReason::Credits, $standings->stopped('client-2', null, 0));
        // A second subscription has its own. keelie does not have the 10 of this caller yet.
        $standings->read(self::answer('15', 'client-2', 'sub-2'), 0);
        self::assertSame(StopReason::Credits, $standings->stopped('client-1', null, 0));
        self::assertNull($standings->stopped('client-2', null, 0));
    }

    public function testARevokedCredentialDoesNotStopTheOthers(): void
    {
        $standings = new Standings();
        foreach (['client-1', 'client-2'] as $client) {
            $standings->stopped($client, null, 0);
            $standings->read(self::answer('20', $client), 0);
        }
        $standings->read(self::answer('0', by: 'credential_revoked'), 0);
        self::assertSame(StopReason::CredentialRevoked, $standings->stopped('client-1', null, 0));
        self::assertNull($standings->stopped('client-2', null, 0));
    }

    public function testAStopEndsWhenKeelieNoLongerAnswers(): void
    {
        $standings = new Standings();
        $standings->stopped('client-1', null, 0);
        $standings->read(self::answer('0'), 0);
        self::assertSame(StopReason::Credits, $standings->stopped('client-1', null, Standings::STOP_SECONDS));
        self::assertNull($standings->stopped('client-1', null, Standings::STOP_SECONDS + 1));
        self::assertSame(['client-1'], self::asked($standings, Standings::STOP_SECONDS + 1));
    }

    public function testWhoToAskAbout(): void
    {
        $standings = new Standings();
        $standings->stopped('client-1', null, 0);
        self::assertSame(['client-1'], self::asked($standings, 0));

        $standings->read(self::answer('5'), 0, $standings->toAsk(0, 5));
        self::assertSame([], self::asked($standings, 20));
        // An old standing, on a call.
        $standings->stopped('client-1', null, Standings::STALE_SECONDS + 1);
        self::assertSame(['client-1'], self::asked($standings, Standings::STALE_SECONDS + 1));

        $standings->read(self::answer('0'), 40);
        self::assertSame([], self::asked($standings, 44));
        self::assertSame(['client-1'], self::asked($standings, 45));
        // Nobody calls any more.
        self::assertSame([], self::asked($standings, 40 + Standings::FORGET_SECONDS));
    }

    public function testACallerKeelieDoesNotKnowPasses(): void
    {
        $standings = new Standings();
        $standings->stopped('client-1', null, 0);
        $standings->read(self::answer('0'), 0);
        $known = $standings->toAsk(5, 5);
        self::assertCount(1, $known);
        $standings->read(Json::lenient('{"standings":[]}'), 6, $known);
        self::assertNull($standings->stopped('client-1', null, 6));
        self::assertSame([], self::asked($standings, 6));
    }

    public function testAnAnswerThatIsNotAStandingStopsNobody(): void
    {
        $answers = array_map(Json::lenient(...), [
            'null', '[]', '{}', '{"standings":null}', '{"standings":{}}', '{"standings":[null,3,{},{"client_id":3}]}',
        ]);
        foreach ([...$answers, self::answer('NaN'), self::answer('many'), self::answer("0\n"), self::answer(0)] as $n => $bad) {
            $standings = new Standings();
            $standings->stopped('client-1', null, 0);
            $standings->read($bad, 0);
            self::assertNull($standings->stopped('client-1', null, 0), "answer {$n}");
        }
    }

    public function testTheNumberOfCallersIsBounded(): void
    {
        $standings = new Standings(3);
        for ($n = 0; $n < 10; $n++) {
            $standings->stopped("client-{$n}", null, $n);
            $standings->read(self::answer('5', "client-{$n}", "sub-{$n}"), $n);
        }
        self::assertSame([3, 3], $standings->size());
        self::assertSame([], self::asked($standings, 10));
        // A name of digits alone is an int as the key of a PHP array.
        self::assertNull($standings->stopped('12345', null, 10));
        self::assertSame(['12345'], self::asked($standings, 10));
    }

    public function testMillionthsNeverOverflow(): void
    {
        self::assertSame(1_250_000, Standings::millionths('1.25'));
        self::assertSame(-1, Standings::millionths('-0.000001'));
        self::assertSame(0, Standings::millionths('000'));
        foreach (['', '-', '.5', '1.', '1e3', '+1', ' 1', "1\n", '١'] as $bad) {
            self::assertNull(Standings::millionths($bad), $bad);
        }
        $huge = Standings::millionths(str_repeat('9', 40));
        self::assertIsInt($huge);
        self::assertSame(-$huge, Standings::millionths('-' . str_repeat('9', 40)));
        self::assertSame($huge, Standings::millionths('9999999999999'));

        $standings = new Standings();
        $standings->stopped('client-1', null, 0);
        $standings->read(self::answer('5'), 0);
        for ($n = 0; $n < 5; $n++) {
            $standings->spend('client-1', null, $huge, 0);
        }
        self::assertSame(StopReason::Credits, $standings->stopped('client-1', null, 0));
        $standings->settle('client-1', null, $huge);
        $standings->read(self::answer(str_repeat('9', 40)), 1);
        self::assertNull($standings->stopped('client-1', null, 1));
    }
}

/** keelie's ledger for one Consumer. */
final class Ledger implements KeelieClient
{
    public ?int $balance = 30;
    public string $limitedBy = 'credits';
    /** @var list<list<array<string, string>>> */
    public array $checks = [];
    public int $reports = 0;
    public bool $down = false;
    /** A keelie from before the stop answers 404 to a check, and no standings in a report. */
    public bool $old = false;

    public function request(string $method, string $path, ?string $body = null, array $headers = [], ?float $timeoutSeconds = null): Response
    {
        if ($this->down) {
            throw new TransportError('connection refused');
        }
        $sent = json_decode((string) $body, true);
        if ($path === UsageReporter::STANDINGS_PATH) {
            $this->checks[] = $sent['callers'];
            $named = $sent['callers'];
            if ($this->old) {
                return new Response(404);
            }
        } else {
            $this->reports++;
            $named = $sent['events'];
            if ($this->balance !== null) {
                $this->balance -= (int) array_sum(array_column($named, 'credits'));
            }
            if ($this->old) {
                return new Response(200, [], '{"accepted":1,"duplicates":0}');
            }
        }
        $standings = [];
        foreach ($named as $caller) {
            $standings[$caller['client_id']] = [
                'client_id' => $caller['client_id'],
                'consumer_id' => $caller['consumer_id'] ?? null,
                'subscription_id' => 'sub-1',
                'credits_left' => $this->balance === null ? null : (string) max($this->balance, 0),
                'limited_by' => $this->balance === null ? null : $this->limitedBy,
            ];
        }

        return new Response(200, [], (string) json_encode(['standings' => array_values($standings)]));
    }
}

/** The Provider's API: it records the cost of each call that runs. */
final class Sun implements RequestHandlerInterface
{
    public function __construct(private readonly UsageReporter $reporter, private readonly int $cost)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $claims = TokenGuard::claims($request);
        $this->reporter->record($claims->azp, 'GET /v1/sun', credits: $this->cost, consumerId: $claims->consumerId);

        return Support::factory()->createResponse(200);
    }
}
