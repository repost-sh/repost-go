package tlsx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// connectionAttemptDelay is how long a dial waits on one address before it
// also tries the next (RFC 8305's Connection Attempt Delay).
const connectionAttemptDelay = 250 * time.Millisecond

type dialFunc func(context.Context, string, string) (net.Conn, error)

// DialTCP resolves and connects under one total connect budget.
func DialTCP(ctx context.Context, address string, timeout time.Duration, resolver Resolver) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	connectContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addresses, err := resolve(connectContext, host, resolver)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	dialer := &net.Dialer{}
	return dialResolved(connectContext, port, addresses, connectionAttemptDelay, dialer.DialContext)
}

// dialResolved connects to the first address that answers, Happy Eyeballs
// style (RFC 8305): address families interleaved, the next attempt started
// when the one before fails or after attemptDelay, the losers closed.
//
// When every address fails it returns the most telling failure (see
// dialFailureRank), the earlier address on a tie. Reporting whichever failed
// last made the outcome a race: a host whose ::1 refuses and whose 127.0.0.1
// accepts and resets was reported as refused or reset by scheduling alone.
func dialResolved(ctx context.Context, port string, addresses []netip.Addr, attemptDelay time.Duration, dial dialFunc) (net.Conn, error) {
	dialContext, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		index      int
		connection net.Conn
		err        error
	}
	addresses = interleaveFamilies(addresses)
	results := make(chan result, len(addresses))
	started, pending := 0, 0
	startNext := func() {
		index, address := started, addresses[started]
		started++
		pending++
		go func() {
			connection, err := dial(dialContext, "tcp", net.JoinHostPort(address.String(), port))
			results <- result{index: index, connection: connection, err: err}
		}()
	}
	startNext()
	delay := time.NewTimer(attemptDelay)
	defer delay.Stop()

	var winner net.Conn
	best := result{index: len(addresses)}
	for pending > 0 {
		select {
		case current := <-results:
			pending--
			switch {
			case current.connection == nil:
				if rank := dialFailureRank(current.err); rank > dialFailureRank(best.err) ||
					(rank == dialFailureRank(best.err) && current.index < best.index) {
					best = current
				}
			case winner == nil:
				winner = current.connection
				cancel()
			default:
				_ = current.connection.Close()
			}
		case <-delay.C:
		}
		if winner == nil && started < len(addresses) && dialContext.Err() == nil {
			startNext()
			delay.Reset(attemptDelay)
		}
	}
	if winner != nil {
		return winner, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, best.err
}

// dialFailureRank orders dial failures by what they say about the server:
// one that was reached and dropped the connection outranks a timeout, which
// outranks a refusal or an unreachable address.
func dialFailureRank(err error) int {
	var netErr net.Error
	switch {
	case err == nil:
		return 0
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF):
		return 3
	case errors.As(err, &netErr) && netErr.Timeout():
		return 2
	default:
		return 1
	}
}

// interleaveFamilies alternates IPv6 and IPv4 addresses, starting with the
// family of the first, each family in its resolved order (RFC 8305 §4).
func interleaveFamilies(addresses []netip.Addr) []netip.Addr {
	var first, second []netip.Addr
	for _, address := range addresses {
		if address.Is4() == addresses[0].Is4() {
			first = append(first, address)
		} else {
			second = append(second, address)
		}
	}
	interleaved := make([]netip.Addr, 0, len(addresses))
	for i := range max(len(first), len(second)) {
		if i < len(first) {
			interleaved = append(interleaved, first[i])
		}
		if i < len(second) {
			interleaved = append(interleaved, second[i])
		}
	}
	return interleaved
}

func resolve(ctx context.Context, host string, resolver Resolver) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address}, nil
	}
	if resolver != nil {
		return resolver(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
