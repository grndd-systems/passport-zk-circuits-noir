//registerIdentity_11_256_3_5_576_248_1_1808_5_296
pub mod test_main;
use noir_dl::not_passports_zk_circuits::register_identity;

fn main(
	dg1: [u8; 128],
	dg15: [u8; 320],
	ec: [u8; 320],
	sa: [u8; 128],
	pk: [Field; 18],
	reduction_pk: [Field; 18],
	sig: [Field; 18],
	sk_identity: Field,
	icao_root: Field,
	inclusion_branches: [Field; 80]) -> pub (Field, Field, Field, Field, Field){
	let tmp = register_identity::<
		128,
		320,
		320,
		128,
		18,
		0,
		32,
		32,
		11,
		31,
		226,
		72,
		1,
		37>(
	dg1, dg15, ec, sa, pk, reduction_pk, sig, sk_identity, icao_root, inclusion_branches);
	(tmp.0, tmp.1, tmp.2, tmp.3, icao_root)
}