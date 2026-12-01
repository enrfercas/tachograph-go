package card

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/way-platform/tachograph-go/internal/dd"
)

func TestActivityCircularRecordHeaderAndPayload(t *testing.T) {
	day := time.Date(2025, 8, 3, 0, 0, 0, 0, time.UTC)
	record := activityMidnightTestRecord(day, 0x0000, 0x183B)
	const capacity = 40
	for _, tt := range []struct {
		name        string
		beforeLimit int
	}{
		{"contiguous record", 28},
		{"header ends at limit", 4},
		{"header split after byte one", 1},
		{"header split after byte two", 2},
		{"header split after byte three", 3},
		{"date split", 6},
		{"midnight word split", 13},
		{"driving word split", 15},
		{"record ends at limit", 16},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ring := make([]byte, capacity)
			start := capacity - tt.beforeLimit
			fillActivityTestRing(ring, start, record)
			it := NewCyclicRecordIterator(ring, start, start)
			if !it.Next() {
				t.Fatalf("record ended early: %v", it.Err())
			}
			got, position, length := it.Record()
			if position != start || length != len(record) || !bytes.Equal(got, record) {
				t.Fatalf("incorrect original bytes at %d: %x", position, got)
			}
			if it.Next() || it.Err() != nil {
				t.Fatal("one daily record must be read exactly once")
			}

			ef := activityTestEF(ring, start, start)
			opts := UnmarshalOptions{UnmarshalOptions: dd.UnmarshalOptions{PreserveRawData: true}}
			data, err := opts.unmarshalDriverActivityData(ef)
			if err != nil {
				t.Fatal(err)
			}
			days := data.GetDailyRecords()
			if len(days) != 1 || !days[0].GetValid() || !days[0].GetActivityRecordDate().AsTime().Equal(day) {
				t.Fatal("decoded record lost its original date or validity")
			}
			changes := days[0].GetActivityChangeInfo()
			if len(changes) != 2 || !bytes.Equal(changes[0].GetRawData(), record[12:14]) ||
				!bytes.Equal(changes[1].GetRawData(), record[14:16]) || changes[1].GetTimeOfChangeMinutes() != 59 {
				t.Fatal("decoded activity words do not match the original bytes")
			}
			roundTrip, err := (MarshalOptions{}).MarshalDriverActivity(data)
			if err != nil || !bytes.Equal(roundTrip, ef) {
				t.Fatal("round-trip changed the original EF")
			}
		})
	}
}

func TestActivityCircularChainContainsOnlyActiveRecords(t *testing.T) {
	const capacity = 100
	ring := make([]byte, capacity)
	day := time.Date(2025, 8, 3, 0, 0, 0, 0, time.UTC)
	record := activityMidnightTestRecord(day, 0, 0x1001)
	size := len(record)
	oldest, newest := 66, 30 // Sixteen bytes per record, third header splits at 98.
	fillActivityTestRing(ring, oldest-size, activityMidnightTestRecord(day.AddDate(0, 0, -1), 0x6000, 0x1001))
	for i := 0; i < 5; i++ {
		current := activityMidnightTestRecord(day.AddDate(0, 0, i), 0, 0x1001)
		// Even a plausible predecessor is outside the chain at the oldest pointer.
		binary.BigEndian.PutUint16(current[:2], uint16(size))
		fillActivityTestRing(ring, (oldest+i*size)%capacity, current)
	}
	data, err := (UnmarshalOptions{}).unmarshalDriverActivityData(activityTestEF(ring, oldest, newest))
	if err != nil {
		t.Fatal(err)
	}
	records := data.GetDailyRecords()
	if len(records) != 5 {
		t.Fatalf("want five active records, got %d", len(records))
	}
	for i, r := range records {
		if !r.GetValid() || !r.GetActivityRecordDate().AsTime().Equal(day.AddDate(0, 0, i)) {
			t.Fatalf("unexpected record at index %d: %v", i, r)
		}
	}
}

func TestActivityCircularRejectsInvalidHeaderAndLinks(t *testing.T) {
	day := time.Date(2025, 8, 3, 0, 0, 0, 0, time.UTC)
	record := activityMidnightTestRecord(day, 0)
	const capacity = 32
	start := capacity - 2
	ring := make([]byte, capacity)
	fillActivityTestRing(ring, start, record)
	for _, tt := range []struct {
		name   string
		ring   []byte
		newest int
		oldest int
	}{
		{"header shorter than four available bytes", []byte{1, 0, 7}, 2, 2},
		{"newest at capacity", ring, capacity, start},
		{"oldest at capacity", ring, start, capacity},
		{"negative newest", ring, -1, start},
		{"negative oldest", ring, start, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if it := NewCyclicRecordIterator(tt.ring, tt.newest, tt.oldest); it.Next() {
				t.Fatal("invalid position or capacity yielded a record")
			}
		})
	}
	t.Run("declared split record exceeds capacity", func(t *testing.T) {
		bad := bytes.Clone(record)
		binary.BigEndian.PutUint16(bad[2:4], capacity+2)
		fillActivityTestRing(ring, start, bad)
		if it := NewCyclicRecordIterator(ring, start, start); it.Next() {
			t.Fatal("iterator accepted a truncated record and reread the ring")
		}
	})
	t.Run("conflicting split predecessor length", func(t *testing.T) {
		ring := make([]byte, capacity)
		latest := bytes.Clone(record)
		binary.BigEndian.PutUint16(latest[:2], uint16(len(record)+2))
		fillActivityTestRing(ring, start, record)
		newest := (start + len(record) + 2) % capacity
		fillActivityTestRing(ring, newest, latest)
		it := NewCyclicRecordIterator(ring, newest, start)
		if !it.Next() || it.Next() {
			t.Fatal("inconsistent predecessor must stop traversal at the valid latest record")
		}
	})
	t.Run("invalid closed cycle", func(t *testing.T) {
		cycle := append(bytes.Clone(record), record...)
		size := len(record)
		binary.BigEndian.PutUint16(cycle[:2], uint16(size))
		binary.BigEndian.PutUint16(cycle[size:], uint16(size))
		// Neither member matches the claimed oldest pointer. The second link
		// leads back to the newest record, which must never be exposed twice.
		it := NewCyclicRecordIterator(cycle, size, 1)
		if !it.Next() || !it.Next() || it.Next() {
			t.Fatal("closed cycle must stop after both distinct records")
		}
	})
}

func fillActivityTestRing(ring []byte, start int, record []byte) {
	for i, b := range record {
		ring[(start+i)%len(ring)] = b
	}
}

func activityTestEF(ring []byte, oldest, newest int) []byte {
	ef := binary.BigEndian.AppendUint16(nil, uint16(oldest))
	ef = binary.BigEndian.AppendUint16(ef, uint16(newest))
	return append(ef, ring...)
}
