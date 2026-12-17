package argon2

import "testing"

func BenchmarkNewHash(b *testing.B) {
	const password = "correct horse battery staple"
	b.ReportAllocs()
	for b.Loop() {
		hash, err := NewHash(password, RecommendedTime, RecommendedMemory)
		if err != nil {
			b.Fatal(err)
		}
		if hash == "" {
			b.Fatal("empty hash")
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	const password = "correct horse battery staple"
	hash, err := NewHash(password, RecommendedTime, RecommendedMemory)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := Check(hash, password); err != nil {
			b.Fatal(err)
		}
	}
}
