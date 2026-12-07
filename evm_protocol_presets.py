"""Curated L1/L2 live DeFi protocol watchlist presets for evm_patch_drift_oracle."""
from __future__ import annotations

from typing import Any, Dict

PROTOCOL_PRESETS: Dict[str, Dict[str, Any]] = {
    "aave_v3_eth": {
        "category": "lending",
        "description": "Aave V3 Ethereum core Pool proxy & PoolAddressesProvider",
        "targets": [
            {
                "label": "AaveV3PoolProxy",
                "chain": "ethereum",
                "address": "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
                "view_probes": ["ADDRESSES_PROVIDER()", "FLASHLOAN_PREMIUM_TOTAL()"],
            },
            {
                "label": "AaveV3AddressesProvider",
                "chain": "ethereum",
                "address": "0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e",
                "view_probes": ["getPool()"],
            },
        ],
    },
    "aave_v4_eth": {
        "category": "lending",
        "description": "Aave V4 Ethereum Core Hub & Bluechip Spoke live proxies",
        "targets": [
            {
                "label": "AaveV4CoreHub",
                "chain": "ethereum",
                "address": "0xCca852Bc40e560adC3b1Cc58CA5b55638ce826c9",
                "view_probes": ["authority()"],
            },
            {
                "label": "AaveV4BluechipSpoke",
                "chain": "ethereum",
                "address": "0x973a023A77420ba610f06b3858aD991Df6d85A08",
                "view_probes": ["authority()", "getReserveCount()"],
            },
        ],
    },
    "compound_v3_eth": {
        "category": "lending",
        "description": "Compound V3 Comet cUSDCv3 & cWETHv3 Ethereum proxies",
        "targets": [
            {
                "label": "CometUSDCv3",
                "chain": "ethereum",
                "address": "0xc3d688B66703497DAA19211EEdff47f25384cdc3",
                "view_probes": ["totalSupply()", "totalBorrow()"],
            },
            {
                "label": "CometWETHv3",
                "chain": "ethereum",
                "address": "0xA17581A9E3356d9A858b789D68B4d866e593aE94",
                "view_probes": ["totalSupply()"],
            },
        ],
    },
    "morpho_blue_eth": {
        "category": "lending",
        "description": "Morpho Blue immutable core & Steakhouse USDC MetaMorpho vault",
        "targets": [
            {
                "label": "MorphoBlue",
                "chain": "ethereum",
                "address": "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb",
                "view_probes": ["owner()"],
            },
            {
                "label": "SteakhouseMetaMorphoUSDC",
                "chain": "ethereum",
                "address": "0xBEEF01735c132Ada46AA9aA4c54623cAA92A64CB",
                "view_probes": ["totalAssets()", "fee()"],
            },
        ],
    },
    "lido_core_eth": {
        "category": "liquid_staking",
        "description": "Lido stETH & WithdrawalQueueERC721 Ethereum mainnet contracts",
        "targets": [
            {
                "label": "LidoStETH",
                "chain": "ethereum",
                "address": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",
                "view_probes": ["getTotalPooledEther()", "isStakingPaused()"],
            },
            {
                "label": "LidoWithdrawalQueue",
                "chain": "ethereum",
                "address": "0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1",
                "view_probes": ["isPaused()"],
            },
        ],
    },
    "eigenlayer_eth": {
        "category": "restaking",
        "description": "EigenLayer StrategyManager & DelegationManager Ethereum proxies",
        "targets": [
            {
                "label": "StrategyManager",
                "chain": "ethereum",
                "address": "0x858646372CC42E1A627fcE94aa7A7033e7CF075A",
                "view_probes": ["paused()"],
            },
            {
                "label": "DelegationManager",
                "chain": "ethereum",
                "address": "0x39053D51B77DC0d36036Fc1fCc8Cb819df8Ef37A",
                "view_probes": ["paused()"],
            },
        ],
    },
    "pendle_eth": {
        "category": "yield_trading",
        "description": "Pendle Router V4 & MarketFactoryV3 Ethereum contracts",
        "targets": [
            {
                "label": "PendleRouterV4",
                "chain": "ethereum",
                "address": "0x888888888889758F76e7103c6CbF23ABbF58F946",
                "view_probes": ["owner()"],
            },
            {
                "label": "PendleMarketFactoryV3",
                "chain": "ethereum",
                "address": "0x6fcf753f2C67b83f7B09746Bbc4FA0047b35D050",
                "view_probes": ["treasury()", "owner()"],
            },
        ],
    },
    "veda_flagship_eth": {
        "category": "vaults",
        "description": "Veda Ether.Fi Liquid ETH vault + queue & Staked ETHFI BoringVault",
        "targets": [
            {
                "label": "EtherFiLiquidETHVault",
                "chain": "ethereum",
                "address": "0xf0bb20865277aBd641a307eCe5Ee04E79073416C",
                "view_probes": ["totalSupply()", "authority()"],
            },
            {
                "label": "EtherFiLiquidETHQueue",
                "chain": "ethereum",
                "address": "0x0D2dF071207E18Ca8638b4f04E98c53155eC2cE0",
                "view_probes": ["isPaused()"],
            },
            {
                "label": "StakedETHFIBoringVault",
                "chain": "ethereum",
                "address": "0x86B5780b606940Eb59A062aA85a07959518c0161",
                "view_probes": ["totalSupply()"],
            },
        ],
    },
    "harvest_arb_live": {
        "category": "yield_aggregator",
        "description": "Harvest Finance Arbitrum live EulerLendStrategy & Vault pair",
        "targets": [
            {
                "label": "HarvestArbEulerStrategy",
                "chain": "arbitrum",
                "address": "0x539e399478f31cc330E769BcB8D54C2CE249Ca6B",
                "view_probes": ["pendingFee()", "feeFloor()", "investedUnderlyingBalance()"],
            },
            {
                "label": "HarvestArbEulerVault",
                "chain": "arbitrum",
                "address": "0x857a6072754532Ae77AdA617a7d0900B63c1e2A1",
                "view_probes": ["totalSupply()", "underlying()"],
            },
        ],
    },
    "yearn_yrobotreasury_eth": {
        "category": "treasury_governance",
        "description": "Yearn RoboTreasury Ethereum core governance, buyback, splitter, and guard contracts",
        "targets": [
            {
                "label": "Treasury",
                "chain": "ethereum",
                "address": "0xEf77cc176c748d291EfB6CdC982c5744fC7211c8",
                "view_probes": ["management()", "pending_management_time()"],
            },
            {
                "label": "RoboTreasury",
                "chain": "ethereum",
                "address": "0x05f0357d5473de607f2220eC150E7a402041e38d",
                "view_probes": ["treasury()", "management()"],
            },
            {
                "label": "YfiBuybackbucket",
                "chain": "ethereum",
                "address": "0xcd23d7FFbcC1ad53d4B675668c5c4eF586f630b7",
                "view_probes": ["treasury()"],
            },
            {
                "label": "Splitbucket",
                "chain": "ethereum",
                "address": "0x43c39e510Ee9D37f5917bCaA08bda031EBBF9dA6",
                "view_probes": ["above_floor()", "num_buckets()", "management()"],
            },
            {
                "label": "Guard",
                "chain": "ethereum",
                "address": "0x81d53a081921F6fD8D1AD86c427FA3FE4013f7d1",
                "view_probes": ["robo()", "whitelist()", "operator()"],
            },
        ],
    },
    "yearn_base_strategies": {
        "category": "yield_aggregator",
        "description": "Yearn V3 Base MoonwellLenderBorrower live TokenizedStrategy deployments",
        "targets": [
            {
                "label": "YearnMoonwellUSDC",
                "chain": "base",
                "address": "0x945df73d55557ea23c0c35cd350d8de3b745287e",
                "view_probes": ["totalAssets()", "totalSupply()", "isShutdown()", "management()"],
            },
            {
                "label": "YearnMoonwellWETH",
                "chain": "base",
                "address": "0xfdb431e661372fa1146efb70bf120ecded944a78",
                "view_probes": ["totalAssets()", "totalSupply()", "isShutdown()", "management()"],
            },
            {
                "label": "YearnMoonwellEURC",
                "chain": "base",
                "address": "0x03c5aff0cd5e40889d689fd9d9caff286b1bd7fb",
                "view_probes": ["totalAssets()", "totalSupply()", "isShutdown()", "management()"],
            },
        ],
    },
    "aero_metadex03_base": {
        "category": "dex_ve",
        "description": "Aerodrome MetaDEX03 Base core VotingEscrow, Voter, Metarouter, and Migration",
        "targets": [
            {
                "label": "AeroVotingEscrow",
                "chain": "base",
                "address": "0xBF7977E1521e9a3032bf7243Ee4712f311f13915",
                "view_probes": ["supply()"],
            },
            {
                "label": "AeroVoter",
                "chain": "base",
                "address": "0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6",
                "view_probes": ["MINTER()", "ORCHESTRATOR()", "TOKEN()"],
            },
            {
                "label": "AeroMetarouter",
                "chain": "base",
                "address": "0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98",
                "view_probes": ["WETH()"],
            },
            {
                "label": "AeroMigration",
                "chain": "base",
                "address": "0x22a2F7340a3fB4C7C389D91eE954766B12476721",
                "view_probes": ["owner()"],
            },
        ],
    },
    "cap_cusd_eth": {
        "category": "stablecoin_credit",
        "description": "Cap Ethereum cUSD, StakedCap (stcUSD), Lender, and Delegation EIP-1967 proxies",
        "targets": [
            {
                "label": "CapUSD",
                "chain": "ethereum",
                "address": "0xcCcc62962d17b8914c62D74FfB843d73B2a3cccC",
                "view_probes": ["totalSupply()", "paused()", "decimals()"],
            },
            {
                "label": "StakedCap",
                "chain": "ethereum",
                "address": "0x88887bE419578051FF9F4eb6C858A951921D8888",
                "view_probes": ["totalSupply()", "totalAssets()", "asset()"],
            },
            {
                "label": "CapLender",
                "chain": "ethereum",
                "address": "0x15622c3dbbc5614E6DFa9446603c1779647f01FC",
                "view_probes": ["reservesCount()"],
            },
            {
                "label": "CapDelegation",
                "chain": "ethereum",
                "address": "0xF3E3Eae671000612CE3Fd15e1019154C1a4d693F",
                "view_probes": ["epoch()", "epochDuration()", "feeRecipient()"],
            },
        ],
    },
    "midas_mtbill_eth": {
        "category": "rwa_tokenized_tbill",
        "description": "Midas Ethereum mTBILL token, DepositVault, RedemptionVault, and DataFeed proxies",
        "targets": [
            {
                "label": "MidasMTBILL",
                "chain": "ethereum",
                "address": "0xDD629E5241CbC5919847783e6C96B2De4754e438",
                "view_probes": ["totalSupply()", "paused()", "decimals()"],
            },
            {
                "label": "MidasMTBILLDepositVault",
                "chain": "ethereum",
                "address": "0x99361435420711723aF805F08187c9E6bF796683",
                "view_probes": ["paused()", "mToken()", "instantFee()"],
            },
            {
                "label": "MidasMTBILLRedemptionVault",
                "chain": "ethereum",
                "address": "0xF6e51d24F4793Ac5e71e0502213a9BBE3A6d4517",
                "view_probes": ["paused()", "mToken()", "instantFee()"],
            },
            {
                "label": "MidasMTBILLDataFeed",
                "chain": "ethereum",
                "address": "0xfCEE9754E8C375e145303b7cE7BEca3201734A2B",
                "view_probes": ["getDataInBase18()", "aggregator()", "healthyDiff()"],
            },
        ],
    },
    "oneinch_aqua_eth": {
        "category": "dex_amm",
        "description": "1inch Aqua Ethereum core AquaRouter & AquaSwapVMRouter deterministic deployments",
        "targets": [
            {
                "label": "OneInchAquaRouterEth",
                "chain": "ethereum",
                "address": "0x1111113ccf1426a8e30e2bff5e005d929bf6a90a",
                "view_probes": ["owner()"],
            },
            {
                "label": "OneInchAquaSwapVMRouterEth",
                "chain": "ethereum",
                "address": "0x111111338c5091e8440b67b168bae16a668ac0de",
                "view_probes": ["AQUA()", "owner()"],
            },
        ],
    },
    "oneinch_aqua_base": {
        "category": "dex_amm",
        "description": "1inch Aqua Base mainnet AquaRouter & AquaSwapVMRouter deterministic deployments",
        "targets": [
            {
                "label": "OneInchAquaRouterBase",
                "chain": "base",
                "address": "0x1111113ccf1426a8e30e2bff5e005d929bf6a90a",
                "view_probes": ["owner()"],
            },
            {
                "label": "OneInchAquaSwapVMRouterBase",
                "chain": "base",
                "address": "0x111111338c5091e8440b67b168bae16a668ac0de",
                "view_probes": ["AQUA()", "owner()"],
            },
        ],
    },
    "multipli_avax": {
        "category": "vaults",
        "description": "Multipli Avalanche ERC1967Proxy xUSDC vault & VaultFundManager deployments",
        "targets": [
            {
                "label": "MultipliXUSDCVaultProxyAvax",
                "chain": "avalanche",
                "address": "0xCF0Eb4ac018C06a16ED5c63484823C7805e7599D",
                "view_probes": ["totalAssets()", "totalSupply()", "lastPricePerShare()"],
            },
            {
                "label": "MultipliVaultFundManagerAvax",
                "chain": "avalanche",
                "address": "0x01e676EAA0C9780A88395c651349Cf08Fe52368e",
                "view_probes": ["getTotalAssets()"],
            },
        ],
    },
    "ample_base": {
        "category": "yield_aggregator",
        "description": "Ample Finance Base AmpleEarnFactory & AmpleEarnCrossChainRouter deployments",
        "targets": [
            {
                "label": "AmpleEarnFactoryBase",
                "chain": "base",
                "address": "0x62b304519ee30e205621920454c2802fb99dca67",
                "view_probes": ["owner()"],
            },
            {
                "label": "AmpleCrossChainRouterBase",
                "chain": "base",
                "address": "0xf132654d677034c804cfb6432d27526088deb0c5",
                "view_probes": ["owner()"],
            },
        ],
    },
}
