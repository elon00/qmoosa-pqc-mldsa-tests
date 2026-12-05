import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mldsa_testsSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mldsa_testsMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
