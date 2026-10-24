package test

import (
	"sort"
	"testing"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/test"
)

func TestAll(t *testing.T) {
	assert := test.NewAssert(t)
	params := PrepareParams()

	proveFailedMessage := " is not satisfied:"
	verifyFailedMessage := "pairing doesn't match"

	rl := EmptyUniformRevocationList(2, 4)
	rlSize := rl.Sizes()
	nyms := EmptyRevokedNyms(rlSize)
	rl, err := params.GSK.GenerateRL(rl, nyms, 1)
	assert.NoError(err)
	joinCircuit, signCircuit, updateCircuit, nonRevocationCircuit := PrepareCircuit(rl, params.GPK)

	var signature *zkban.Signature
	t.Run("join req", func(t *testing.T) {
		req, _, err := zkban.RequestJoin(params.Period, joinCircuit.Prover())
		assert.NoError(err)

		assert.NoError(req.Verify(params.Period, joinCircuit.VerifyKey))
	})

	t.Run("sign", func(t *testing.T) {
		signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)

		err = signature.Verify(params.M, params.Period, rl, params.GPK, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
	})

	t.Run("sign-precomputes", func(t *testing.T) {
		signature, err := zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)

		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
		prepared, err := vk.PrecomputeVerify(params.Period, rl, params.GPK)
		assert.NoError(err)

		err = vk.VerifyPrepared(*prepared, params.M, signature)
		assert.NoError(err)
	})

	t.Run("sign-fail", func(t *testing.T) {
		signature, err = zkban.Sign(params.M, params.CNT, params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)

		err = signature.Verify(primitives.NewBigInt(100000000), params.Period, rl, params.GPK, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.ErrorContains(err, verifyFailedMessage)
	})

	t.Run("sign-counter-max-fail", func(t *testing.T) {
		_, err = zkban.Sign(params.M, int64(circuit.MaxSession), params.Signer(), rl, params.GPK, signCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.ErrorContains(err, proveFailedMessage)
	})

	t.Run("update", func(t *testing.T) {
		req, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)

		err = req.Verify(params.NextPeriod, params.Period, rl, params.GPK, updateCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
	})

	t.Run("update-precomputes", func(t *testing.T) {
		req, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)

		vk, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)

		prepared, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
		assert.NoError(err)

		err = vk.VerifyPrepared(*prepared, req, params.NextPeriod, params.Period)
		assert.NoError(err)
	})

	t.Run("update-fail1", func(t *testing.T) {
		rl := EmptyUniformRevocationList(2, 4)
		rlSize := rl.Sizes()
		nyms := EmptyRevokedNyms(rlSize)
		rl.Entries[0].Period = primitives.NewBigInt(params.Period)
		nyms[0][0] = signature.Commit.Nym
		sort.Slice(nyms[0], func(i, j int) bool {
			return nyms[0][i].Cmp(&nyms[0][j].Int) < 0
		})
		rl, err := params.GSK.GenerateRL(rl, nyms, 2)
		assert.NoError(err)
		_, err = zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.ErrorContains(err, proveFailedMessage)
	})

	t.Run("update-fail2", func(t *testing.T) {
		test := func(periodIndex int) {
			rl := EmptyUniformRevocationList(2, 4)
			rlSize := rl.Sizes()
			nyms := EmptyRevokedNyms(rlSize)
			rl, err := params.GSK.GenerateRL(rl, nyms, 1)
			assert.NoError(err)
			req, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationCircuit.Prover())
			assert.NoError(err, proveFailedMessage)

			rl.Entries[periodIndex].Period = primitives.NewBigInt(params.Period)
			nyms[periodIndex] = append(nyms[periodIndex], signature.Commit.Nym)
			sort.Slice(nyms[periodIndex], func(i, j int) bool {
				return nyms[periodIndex][i].Cmp(&nyms[periodIndex][j].Int) < 0
			})
			rl, err = params.GSK.GenerateRL(rl, nyms, 2)
			assert.NoError(err)

			vk, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
			assert.NoError(err, proveFailedMessage)

			cache, err := vk.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
			assert.NoError(err, proveFailedMessage)

			err = vk.VerifyPrepared(*cache, req, params.NextPeriod, params.Period)
			assert.ErrorContains(err, verifyFailedMessage)
		}

		test(0)
		test(1)
	})

	t.Run("refresh-non-revocation-proof", func(t *testing.T) {
		// The same circuit keys work when the number of revoked nyms changes.
		input := witness.EmptyRevocationList(witness.RevocationListSize{3, 8})
		rlSize := input.Sizes()
		nyms := EmptyRevokedNyms(rlSize)
		for i := range nyms {
			for j := range nyms[i] {
				nyms[i][j] = primitives.NewBigInt(int64(100 + j))
			}
		}
		updated, err := params.GSK.GenerateRL(input, nyms, 2)
		assert.NoError(err)
		assert.Error(signature.Verify(params.M, params.Period, updated, params.GPK, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey))
		proof, err := zkban.ProveNonRevocation(signature.Commit.Nym, params.CNT, params.Signer(), updated, params.GPK, nonRevocationCircuit.Prover())
		assert.NoError(err)
		refreshed := *signature
		refreshed.NonRevocationProof = proof
		assert.NoError(refreshed.Verify(params.M, params.Period, updated, params.GPK, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey))

		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
		prepared, err := vk.PrecomputeVerify(params.Period, updated, params.GPK)
		assert.NoError(err)
		assert.Error(vk.VerifyPrepared(*prepared, params.M, signature))
		assert.NoError(vk.VerifyPrepared(*prepared, params.M, &refreshed))
	})

	t.Run("wrong-group-key", func(t *testing.T) {
		_, other, err := witness.RandomGroupKeyPair()
		assert.NoError(err)
		assert.Error(signature.Verify(params.M, params.Period, rl, other, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey))
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
		prepared, err := vk.PrecomputeVerify(params.Period, rl, other)
		assert.NoError(err)
		assert.Error(vk.VerifyPrepared(*prepared, params.M, signature))
	})

	t.Run("missing-non-revocation-proof", func(t *testing.T) {
		incomplete := *signature
		incomplete.NonRevocationProof = nil
		assert.Error(incomplete.Verify(params.M, params.Period, rl, params.GPK, signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey))
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(signCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
		prepared, err := vk.PrecomputeVerify(params.Period, rl, params.GPK)
		assert.NoError(err)
		assert.Error(vk.VerifyPrepared(*prepared, params.M, &incomplete))

		request, err := zkban.RequestUpdate(params.NextPeriod, params.Signer(), rl, params.GPK, updateCircuit.Prover(), nonRevocationCircuit.Prover())
		assert.NoError(err)
		request.NonRevocationProof = nil
		assert.Error(request.Verify(params.NextPeriod, params.Period, rl, params.GPK, updateCircuit.VerifyKey, nonRevocationCircuit.VerifyKey))
		updateVK, err := precomputes.NewUpdateVerificationKeyBLS12381(updateCircuit.VerifyKey, nonRevocationCircuit.VerifyKey)
		assert.NoError(err)
		updatePrepared, err := updateVK.PrecomputeVerify(params.NextPeriod, params.Period, rl, params.GPK)
		assert.NoError(err)
		assert.Error(updateVK.VerifyPrepared(*updatePrepared, request, params.NextPeriod, params.Period))
	})
}
