package card

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	ddv1 "github.com/way-platform/tachograph-go/proto/gen/go/wayplatform/connect/tachograph/dd/v1"
)

func TestActivityDailyRecordMidnightWord(t *testing.T) {
	day := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name        string
		words       []uint16
		wantMinutes []int32
		wantZero    bool
	}{
		{"midnight only", []uint16{0}, []int32{0}, true},
		{"followed by changes", []uint16{0, 0x1023, 0x1828}, []int32{0, 35, 40}, true},
		{"zero after another state", []uint16{0x1000, 0, 0x1828}, []int32{0, 40}, false},
		{"skip FFFF", []uint16{0, 0xFFFF, 0x1023}, []int32{0, 35}, true},
		{"only FFFF", []uint16{0xFFFF}, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Start at offset 10 so the payload wraps. The zero-filled area
			// between the record end and its start is unallocated.
			record := activityMidnightTestRecord(day, tt.words...)
			ring := make([]byte, len(record)+6)
			for i, b := range record {
				ring[(10+i)%len(ring)] = b
			}
			ef := append([]byte{0, 10, 0, 10}, ring...)
			data, err := (UnmarshalOptions{}).unmarshalDriverActivityData(ef)
			if err != nil {
				t.Fatal(err)
			}
			records := data.GetDailyRecords()
			if len(records) != 1 || !records[0].GetValid() || !records[0].GetActivityRecordDate().AsTime().Equal(day) {
				t.Fatal("expected one valid record on the original UTC date")
			}
			var minutes []int32
			changes := records[0].GetActivityChangeInfo()
			for _, change := range changes {
				minutes = append(minutes, change.GetTimeOfChangeMinutes())
			}
			if diff := cmp.Diff(tt.wantMinutes, minutes); diff != "" {
				t.Fatalf("minutes (-want +got):\n%s", diff)
			}
			if tt.wantZero {
				first := changes[0]
				if !bytes.Equal(first.GetRawData(), []byte{0, 0}) ||
					!first.GetInserted() || !first.HasCrew() || first.GetCrew() ||
					first.GetSlot() != ddv1.CardSlotNumber_DRIVER_SLOT ||
					first.GetActivity() != ddv1.DriverActivityValue_BREAK_REST {
					t.Fatalf("midnight word lost its raw or decoded fields: %v", first)
				}
			}
			encoded, err := (MarshalOptions{}).MarshalDriverActivity(data)
			if err != nil || !bytes.Equal(encoded, ef) {
				t.Fatal("raw EF failed round trip")
			}
		})
	}
}

func TestActivityDailyRecordRejectsInvalidMidnight(t *testing.T) {
	day := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	valid := activityMidnightTestRecord(day, 0)
	wrongLength := bytes.Clone(valid)
	binary.BigEndian.PutUint16(wrongLength[2:4], 16)
	badBCD := bytes.Clone(valid)
	badBCD[8] = 0xA0
	for name, payload := range map[string][]byte{
		"no word":     activityMidnightTestRecord(day),
		"odd length":  activityMidnightTestRecord(day, 0)[:13],
		"extra bytes": append(bytes.Clone(valid), 0, 0),
		"truncated":   wrongLength,
		"invalid bcd": badBCD,
		"unset date":  activityMidnightTestRecord(time.Unix(0, 0), 0),
		"not a date":  activityMidnightTestRecord(day.Add(time.Minute), 0),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := (UnmarshalOptions{}).parseSingleActivityDailyRecord(payload); err == nil {
				t.Fatal("invalid daily record was decoded")
			}
		})
	}
	for name, ring := range map[string][]byte{
		"unallocated ring": make([]byte, 32),
		"oversize record":  wrongLength,
		"invalid date":     activityMidnightTestRecord(time.Unix(0, 0), 0),
	} {
		t.Run(name, func(t *testing.T) {
			data, err := (UnmarshalOptions{}).unmarshalDriverActivityData(append(make([]byte, 4), ring...))
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range data.GetDailyRecords() {
				if r.GetValid() || len(r.GetActivityChangeInfo()) != 0 {
					t.Fatal("invalid ring yielded activity")
				}
			}
		})
	}
}

func TestActivityDailyRecordRejectsInconsistentBackwardLink(t *testing.T) {
	day := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	older := activityMidnightTestRecord(day.AddDate(0, 0, -1), 0)
	newer := activityMidnightTestRecord(day, 0x1000)
	// The link lands on the older header, but claims two more bytes than
	// that header declares. Those bytes cannot validate a midnight change.
	binary.BigEndian.PutUint16(newer[0:2], uint16(len(older)+2))
	pointers := binary.BigEndian.AppendUint16(nil, 0)
	pointers = binary.BigEndian.AppendUint16(pointers, uint16(len(older)+2))
	ef := append(pointers, older...)
	ef = append(ef, 0, 0)
	ef = append(ef, newer...)
	data, err := (UnmarshalOptions{}).unmarshalDriverActivityData(ef)
	if err != nil {
		t.Fatal(err)
	}
	records := data.GetDailyRecords()
	if len(records) != 1 || !records[0].GetActivityRecordDate().AsTime().Equal(day) {
		t.Fatal("an inconsistent link must not expose the older midnight word")
	}
}

func activityMidnightTestRecord(day time.Time, words ...uint16) []byte {
	length := 12 + len(words)*2
	record := make([]byte, 12, length)
	binary.BigEndian.PutUint16(record[2:4], uint16(length))
	binary.BigEndian.PutUint32(record[4:8], uint32(day.Unix()))
	for _, word := range words {
		record = binary.BigEndian.AppendUint16(record, word)
	}
	return record
}
