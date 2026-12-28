# frozen_string_literal: true

module Keelie
  # How much each caller may still spend, counted down inside your own process.
  #
  # keelie tells the SDK the credits each caller has left. It answers so to every usage
  # report, and to a check of the callers it names. The SDK takes off the cost of each
  # call your app records, and refuses the next call when nothing is left. keelie is
  # never asked while a request waits.
  #
  # A caller is a +client_id+, with the +consumer_id+ of a token for a person. Callers of
  # one subscription share its credits.
  #
  # What this does not promise:
  #
  # - A caller this process has not seen passes until keelie answers the first check.
  #   That takes one round trip.
  # - A call is counted when your app records it, at its end. Calls that start together
  #   all pass.
  # - Other processes spend the same credits. They are taken off with the next answer of
  #   keelie, after 5 seconds or less.
  # - When keelie has not answered for {STOP_SECONDS}, a stop ends. A lost answer must
  #   not refuse a Consumer who has paid. The token's own expiry is then the bound.
  #
  # It does no I/O and takes no lock: {UsageReporter} calls it under its own. Credits are
  # Integers, in millionths: keelie keeps six places.
  #
  # @api private
  class Standings
    # A stop ends this long after keelie's last answer.
    STOP_SECONDS = 60
    # A caller whose standing is older is read again when it calls. A caller whose use is
    # reported never gets there: each report brings its standing.
    STALE_SECONDS = 30
    # A stopped caller is read at every interval. After this long without a call, it is not.
    FORGET_SECONDS = 3600
    # The most callers held. The one that has not called for longest goes first.
    MAX_CALLERS = 10_000
    PLACES = 6
    AMOUNT = /\A(-?)(\d+)(?:\.(\d+))?\z/
    # What stops one caller alone, and not the others of its subscription.
    STOPS_ONE = { "subscription_inactive" => :subscription_inactive, "credential_revoked" => :credential_revoked }.freeze

    # +subscription+ is the id keelie gave: nil until its first answer. +left+ is nil for
    # no limit, or when it is not known yet.
    Account = Struct.new(:subscription, :callers, :left, :reason)
    # +read_at+ is nil before keelie's first answer. +unreported+ holds the credits
    # recorded here that keelie has not taken yet.
    Known = Struct.new(:account, :called_at, :read_at, :stopped, :unreported) do
      def reason
        return stopped if stopped

        account.reason if account.left && account.left <= 0
      end
    end
    private_constant :Account, :Known

    # Credits in millionths, or nil if +amount+ is not a plain decimal String.
    def self.millionths(amount)
      match = AMOUNT.match(amount) if amount.is_a?(String) && amount.valid_encoding?
      return nil unless match

      number = (match[2] + match[3].to_s.ljust(PLACES, "0")[0, PLACES]).to_i
      match[1] == "-" ? -number : number
    end

    def initialize(max_callers: MAX_CALLERS)
      @max = max_callers
      # In the order of the last call, the oldest first.
      @callers = {}
      @accounts = {}
      @asks = {}
    end

    # The number of callers and of subscriptions held.
    def size = [@callers.size, @accounts.size]

    # Why a call of +caller+ is refused now, or nil, and whether keelie must be asked about
    # it now. A caller is a +[client_id, consumer_id]+.
    def stopped(caller, now)
      known = @callers.delete(caller) || add(now)
      known.called_at = now
      @callers[caller] = known
      known.account.callers[caller] = known
      return [nil, ask(caller)] if known.read_at.nil?

      age = now - known.read_at
      ask_now = age > STALE_SECONDS && ask(caller)
      # An old stop has ended. keelie is asked about it once more, above.
      [age > STOP_SECONDS ? nil : known.reason, ask_now]
    end

    # Take the cost of a call off. True when that leaves nothing, for the first time.
    def spend(caller, credits, now)
      known = @callers[caller]
      if known.nil?
        known = @callers[caller] = add(now)
        known.account.callers[caller] = known
      end
      known.unreported += credits
      before = known.account.left
      return false if before.nil? || !credits.positive?

      known.account.left = before - credits
      before.positive? && !known.account.left.positive?
    end

    # keelie has the event, or never will. The cost stays taken off until the next answer.
    def settle(caller, credits)
      known = @callers[caller]
      known.unreported = [known.unreported - credits, 0].max if known
    end

    # The callers to ask keelie about: the ones in question, and with +refused+ also the
    # ones refused now.
    def to_ask(now, refused:)
      asks = @asks.keys
      return asks unless refused

      asks | @callers.filter_map { |caller, known| caller if known.reason && now - known.called_at < FORGET_SECONDS }
    end

    # Take in the +standings+ of an answer. A caller of +asked+ that is not in it is one
    # keelie does not know: nothing stops it here. What is not a standing is left out.
    def read(answer, now, asked = [])
      items = answer["standings"] if answer.is_a?(Hash)
      return unless items.is_a?(Array)

      seen = items.to_h { |item| [take(item, now), true] }
      asked.each do |caller|
        @asks.delete(caller)
        known = @callers[caller]
        next if known.nil? || seen.key?(caller)

        known.read_at = now
        known.stopped = nil
        move(caller, known, Account.new(nil, {}, nil, :credits))
      end
    end

    private

    # Note that keelie must be asked about +caller+. False if that was noted before.
    def ask(caller)
      return false if @asks.key?(caller)

      @asks[caller] = true
    end

    # Take one standing in. The caller it is for, or nil if it is not a standing.
    def take(item, now)
      return nil unless item.is_a?(Hash)

      client, consumer, subscription, left, by =
        item.values_at("client_id", "consumer_id", "subscription_id", "credits_left", "limited_by")
      return nil unless client.is_a?(String) && [consumer, subscription, left, by].all? { _1.nil? || _1.is_a?(String) }

      credits = Standings.millionths(left)
      return nil if left && credits.nil?

      caller = [client, consumer]
      known = @callers[caller]
      return caller if known.nil?

      known.read_at = now
      known.stopped = STOPS_ONE[by]
      @asks.delete(caller)
      # The credits stay as they are: another credential of the subscription can still work.
      return caller if known.stopped

      if subscription && known.account.subscription != subscription
        account = @accounts[subscription] || Account.new(subscription, {}, nil, :credits)
        move(caller, known, account)
        @accounts[subscription] = account
      end
      account = known.account
      account.reason = by == "spend_limit" ? :spend_limit : :credits
      # keelie does not have the unreported yet, so its number still holds them.
      account.left = credits && (credits - account.callers.each_value.sum(&:unreported))
      caller
    end

    # A new caller. The one that has not called for longest makes room for it.
    def add(now)
      while @callers.size >= @max
        oldest, gone = @callers.shift
        @asks.delete(oldest)
        leave(oldest, gone)
      end
      Known.new(Account.new(nil, {}, nil, :credits), now, nil, nil, 0)
    end

    def move(caller, known, account)
      leave(caller, known)
      known.account = account
      account.callers[caller] = known
    end

    def leave(caller, known)
      account = known.account
      account.callers.delete(caller)
      @accounts.delete(account.subscription) if account.callers.empty? && account.subscription
    end
  end
end
